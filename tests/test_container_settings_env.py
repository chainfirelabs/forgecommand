"""deploy/compose/settings.sh: the guided write of the Compose .env, run against a fake ``docker`` that resolves ``compose config`` from the .env it finds."""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "compose" / "settings.sh"
# `docker compose config` as Compose prints it once it has read ./.env: only the lines settings.sh checks.
FAKE_DOCKER = r'''#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_DIR/docker.log"
[ "$1 $2" = "compose config" ] || exit 0
[ "${FAKE_CONFIG_RC:-0}" = 0 ] || { echo "services.forgecommand.volumes: invalid" >&2; exit 1; }
if [ -n "${FAKE_IGNORE:-}" ]; then echo "name: forgecommand"; exit 0; fi
get() { sed -n "s/^$1=//p" .env | tail -n 1; }
files=$(get COMPOSE_FILE)
project=$(get COMPOSE_PROJECT_NAME)
echo "name: ${project:-forgecommand}"
echo "services:"
echo "  forgecommand:"
image=$(get FORGECOMMAND_IMAGE); echo "    image: ${image:-forgecommand:1.0.0}"
listen=$(get FORGECOMMAND_API_LISTEN); echo "    environment:"; echo "      FORGECOMMAND_API_LISTEN: \"$listen\""
echo "      FORGECOMMAND_API_ALLOW_PLAIN_HTTP: \"$(get FORGECOMMAND_API_ALLOW_PLAIN_HTTP)\""
echo "      FORGECOMMAND_API_ALLOW_HOST: \"$(get FORGECOMMAND_API_ALLOW_HOST)\""
port=$(get FORGECOMMAND_PUBLISH_PORT); echo "    ports:"; echo "      - mode: ingress"; echo "        published: \"${port:-8766}\""
case "$files" in *compose.check-sandbox.yaml*) echo "    security_opt:"; echo "      - seccomp=x.json"; echo "      - apparmor=$(get FORGECOMMAND_APPARMOR_PROFILE)"; echo "      - systempaths=unconfined" ;; esac
case "$files" in *compose.agent.yaml*) echo "      FORGECOMMAND_AGENT_PROGRAM: $(get FORGECOMMAND_AGENT_PROGRAM)"; echo "        target: /usr/local/bin/omp" ;; esac
case "$files" in *compose.worker-listener.yaml*) echo "      FORGECOMMAND_WORKER_LISTEN: 0.0.0.0:9443" ;; esac
volume=$(get FORGECOMMAND_STATE_VOLUME); if [ -n "$volume" ]; then echo "    name: $volume"; fi
exit 0
'''
ALLOWED_KEYS = {
    "COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "FORGECOMMAND_IMAGE", "FORGECOMMAND_API_LISTEN", "FORGECOMMAND_API_ALLOW_PLAIN_HTTP", "FORGECOMMAND_PUBLISH_PORT",
    "FORGECOMMAND_APPARMOR_PROFILE", "FORGECOMMAND_AGENT_PROGRAM", "FORGECOMMAND_WORKER_PUBLISH_ADDRESS", "FORGECOMMAND_STATE_VOLUME", "FORGECOMMAND_API_ALLOW_HOST",
}


class SettingsScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="fc-settings-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        fake = self.bin / "docker"
        fake.write_text(FAKE_DOCKER)
        fake.chmod(0o755)
        self.dir = self.tmp / "fake"
        self.dir.mkdir()
        self.repo = self.tmp / "repo"
        (self.repo / "deploy" / "compose").mkdir(parents=True)
        (self.repo / "deploy" / "compose" / "compose.yaml").write_text("name: x\n")
        self.env = self.repo / ".env"
        self.agent = self.tmp / "agent-program"
        self.agent.write_text("#!/bin/sh\n")
        self.agent.chmod(0o755)

    def run_script(self, *args: str, **extra: str) -> subprocess.CompletedProcess[str]:
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.tmp), "FAKE_DIR": str(self.dir)}
        env.update(extra)
        return subprocess.run(["sh", str(SCRIPT), *args], cwd=self.repo, env=env, text=True, capture_output=True, timeout=60, check=False)

    def plan(self, *options: str, **extra: str) -> subprocess.CompletedProcess[str]:
        return self.run_script("plan", *options, **extra)

    def digest(self, *options: str) -> str:
        result = self.plan(*options)
        self.assertEqual(4, result.returncode, result.stderr)
        found = re.search(r"^Plan digest: ([0-9a-f]{64})$", result.stdout, re.M)
        assert found is not None
        return found.group(1)

    def apply(self, *options: str, **extra: str) -> subprocess.CompletedProcess[str]:
        return self.run_script("apply", "--confirm", self.digest(*options), *options, **extra)

    def lines(self) -> list[str]:
        return self.env.read_text().splitlines()

    def docker_calls(self) -> list[str]:
        path = self.dir / "docker.log"
        return path.read_text().splitlines() if path.exists() else []

    FULL = ("--overlay", "agent", "--agent-program", "", "--overlay", "check-sandbox", "--apparmor", "unconfined",
            "--listen", "0.0.0.0:8766", "--image", "forgecommand:example", "--port", "8794", "--project", "forgecommand-example")

    def full_options(self) -> list[str]:
        return [str(self.agent) if value == "" else value for value in self.FULL]

    def test_script_is_executable_posix_sh_with_usage(self) -> None:
        self.assertTrue(SCRIPT.stat().st_mode & stat.S_IXUSR)
        self.assertEqual("#!/bin/sh", SCRIPT.read_text().splitlines()[0])
        result = self.run_script("-h")
        self.assertEqual(0, result.returncode)
        self.assertIn("settings.sh apply", result.stdout)
        self.assertEqual(2, self.run_script().returncode)

    def test_plan_shows_exact_lines_and_digest_exits_4_and_changes_nothing(self) -> None:
        result = self.plan(*self.full_options())
        self.assertEqual(4, result.returncode, result.stderr)
        self.assertFalse(self.env.exists())
        self.assertEqual([], self.docker_calls())
        out = result.stdout
        self.assertIn("COMPOSE_FILE=deploy/compose/compose.yaml:deploy/compose/compose.agent.yaml:deploy/compose/compose.check-sandbox.yaml", out)
        for line in ("COMPOSE_PROJECT_NAME=forgecommand-example", "FORGECOMMAND_IMAGE=forgecommand:example", "FORGECOMMAND_API_LISTEN=0.0.0.0:8766",
                     "FORGECOMMAND_PUBLISH_PORT=8794", "FORGECOMMAND_APPARMOR_PROFILE=unconfined", f"FORGECOMMAND_AGENT_PROGRAM={self.agent}"):
            self.assertIn(line, out)
        self.assertIn("no token is stored in this file", out)
        self.assertRegex(out, r"apply --confirm [0-9a-f]{64} --overlay agent")

    def test_apply_writes_the_file_and_checks_that_compose_resolves_it(self) -> None:
        result = self.apply(*self.full_options())
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(oct(0o600), oct(stat.S_IMODE(self.env.stat().st_mode)))
        text = self.env.read_text()
        self.assertTrue(text.startswith("# Written by deploy/compose/settings.sh"))
        self.assertIn("FORGECOMMAND_APPARMOR_PROFILE=unconfined", text)
        self.assertEqual(["compose config"], self.docker_calls())
        self.assertIn("plain 'docker compose", result.stdout)
        shown = self.run_script("show")
        self.assertEqual(0, shown.returncode)
        self.assertIn("FORGECOMMAND_PUBLISH_PORT=8794", shown.stdout)

    def test_no_secret_is_written(self) -> None:
        self.assertEqual(0, self.apply(*self.full_options()).returncode)
        keys = {line.split("=", 1)[0] for line in self.lines() if line and not line.startswith("#")}
        self.assertLessEqual(keys, ALLOWED_KEYS)
        self.assertNotRegex("\n".join(line for line in self.lines() if not line.startswith("#")).lower(), r"token|secret|password|key=")

    def test_apply_with_wrong_or_missing_digest_is_refused_and_changes_nothing(self) -> None:
        options = self.full_options()
        result = self.run_script("apply", "--confirm", "b" * 64, *options)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("does not match", result.stderr)
        self.assertIn("What to do:", result.stderr)
        self.assertFalse(self.env.exists())
        self.assertNotEqual(0, self.run_script("apply", *options).returncode)
        digest = self.digest(*options)
        self.assertNotEqual(0, self.run_script("apply", "--confirm", digest, "--port", "8795").returncode)
        self.assertFalse(self.env.exists())
        self.assertEqual([], self.docker_calls())

    def test_digest_follows_the_file_so_a_change_after_plan_is_refused(self) -> None:
        digest = self.digest("--port", "8794")
        self.env.write_text("FOO=bar\n")
        result = self.run_script("apply", "--confirm", digest, "--port", "8794")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("does not match", result.stderr)
        self.assertEqual(["FOO=bar"], self.lines())

    def test_other_lines_survive_and_a_copy_is_kept(self) -> None:
        original = "# my notes\nFORGECOMMAND_STATE_VOLUME=forgecommand_forgecommand-state-restored-20261001000000\n\nFOO=bar\nFORGECOMMAND_PUBLISH_PORT=9000\n"
        self.env.write_text(original)
        result = self.apply("--port", "8794", "--image", "forgecommand:example")
        self.assertEqual(0, result.returncode, result.stderr)
        lines = self.lines()
        for kept in ("# my notes", "FORGECOMMAND_STATE_VOLUME=forgecommand_forgecommand-state-restored-20261001000000", "", "FOO=bar"):
            self.assertIn(kept, lines)
        self.assertEqual(1, lines.count("FORGECOMMAND_PUBLISH_PORT=8794"))
        self.assertNotIn("FORGECOMMAND_PUBLISH_PORT=9000", lines)
        self.assertEqual(lines.index("FORGECOMMAND_PUBLISH_PORT=8794"), lines.index("FOO=bar") + 1)
        copies = list(self.repo.glob(".env.before-settings-*"))
        self.assertEqual(1, len(copies))
        self.assertEqual(original, copies[0].read_text())

    def test_a_second_apply_starts_from_what_the_file_holds(self) -> None:
        self.assertEqual(0, self.apply(*self.full_options()).returncode)
        result = self.apply("--image", "forgecommand:newer")
        self.assertEqual(0, result.returncode, result.stderr)
        text = self.env.read_text()
        self.assertIn("FORGECOMMAND_IMAGE=forgecommand:newer", text)
        self.assertIn("FORGECOMMAND_PUBLISH_PORT=8794", text)
        self.assertIn("compose.check-sandbox.yaml", text)
        again = self.apply("--image", "forgecommand:newer")
        self.assertEqual(0, again.returncode, again.stderr)
        self.assertIn("Nothing was changed", again.stdout)

    def test_remove_overlay_and_unset_take_their_lines_out(self) -> None:
        self.assertEqual(0, self.apply(*self.full_options()).returncode)
        result = self.apply("--remove-overlay", "agent", "--unset", "listen")
        self.assertEqual(0, result.returncode, result.stderr)
        text = self.env.read_text()
        self.assertNotIn("compose.agent.yaml", text)
        self.assertNotIn("FORGECOMMAND_AGENT_PROGRAM", text)
        self.assertNotIn("FORGECOMMAND_API_LISTEN", text)
        self.assertIn("compose.check-sandbox.yaml", text)

    def test_symlink_is_refused(self) -> None:
        target = self.tmp / "elsewhere"
        target.write_text("KEEP=1\n")
        self.env.symlink_to(target)
        result = self.plan("--port", "8794")
        self.assertEqual(1, result.returncode)
        self.assertIn("symbolic link", result.stderr)
        self.assertIn("What to do:", result.stderr)
        self.assertEqual("KEEP=1\n", target.read_text())

    def test_rollback_puts_the_old_file_back_when_compose_does_not_use_the_values(self) -> None:
        original = "FOO=bar\nFORGECOMMAND_PUBLISH_PORT=9000\n"
        self.env.write_text(original)
        digest = self.digest("--port", "8794")
        result = self.run_script("apply", "--confirm", digest, "--port", "8794", FAKE_IGNORE="1")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("published: 8794", result.stderr)
        self.assertIn("put back", result.stderr)
        self.assertEqual(original, self.env.read_text())
        self.assertEqual([], list(self.repo.glob(".env.before-settings-*")))

    def test_rollback_removes_a_file_that_did_not_exist_and_reports_compose_errors(self) -> None:
        digest = self.digest("--port", "8794")
        result = self.run_script("apply", "--confirm", digest, "--port", "8794", FAKE_CONFIG_RC="1")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("could not read the new settings", result.stderr)
        self.assertFalse(self.env.exists())

    def test_shell_environment_override_is_refused(self) -> None:
        result = self.plan("--port", "8794", FORGECOMMAND_IMAGE="forgecommand:old")
        self.assertEqual(1, result.returncode)
        self.assertIn("FORGECOMMAND_IMAGE is set in this shell's environment", result.stderr)
        self.assertIn("unset FORGECOMMAND_IMAGE", result.stderr)

    def test_overlay_without_its_value_and_value_without_its_overlay_are_refused(self) -> None:
        for options, text in (
            (("--overlay", "agent"), "needs --agent-program"),
            (("--overlay", "worker-listener"), "needs --worker-address"),
            (("--apparmor", "unconfined"), "check-sandbox overlay, which is not in use"),
            (("--agent-program", str(self.agent)), "agent overlay, which is not in use"),
            (("--worker-address", "10.0.0.20"), "worker-listener overlay, which is not in use"),
            (("--overlay", "agent", "--agent-program", "relative/agent"), "not an absolute path"),
            (("--overlay", "agent", "--agent-program", str(self.tmp / "missing")), "not a regular file"),
            (("--overlay", "nope"), "not an overlay"),
        ):
            result = self.plan(*options)
            self.assertEqual(1, result.returncode, options)
            self.assertIn(text, result.stderr, options)
            self.assertIn("What to do:", result.stderr)
        self.assertFalse(self.env.exists())

    def test_worker_listener_overlay(self) -> None:
        result = self.apply("--overlay", "worker-listener", "--worker-address", "10.0.0.20")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("FORGECOMMAND_WORKER_PUBLISH_ADDRESS=10.0.0.20", self.env.read_text())

    def test_bad_values_are_refused_before_anything_is_written(self) -> None:
        for options, text in (
            (("--image", "a b"), "not a plain image name"),
            (("--image", "x$HOME"), "not a plain image name"),
            (("--port", "99999"), "outside 1 to 65535"),
            (("--port", "80a"), "not a number"),
            (("--project", "Upper"), "not a valid project name"),
            (("--listen", "8766"), "not an address with a port"),
            (("--unset", "bogus"), "is not a setting this command knows"),
        ):
            result = self.plan(*options)
            self.assertEqual(1, result.returncode, options)
            self.assertIn(text, result.stderr, options)
        self.assertFalse(self.env.exists())

    def test_a_managed_key_in_an_unusual_form_or_twice_is_refused(self) -> None:
        for body, text in (("FORGECOMMAND_IMAGE: x\n", "does not rewrite"), ("FORGECOMMAND_IMAGE\n", "does not rewrite"),
                           ("FORGECOMMAND_IMAGE=a\nFORGECOMMAND_IMAGE=b\n", "twice"), ('FORGECOMMAND_IMAGE="a b"\n', "quotes, spaces")):
            self.env.write_text(body)
            result = self.plan("--port", "8794")
            self.assertEqual(1, result.returncode, body)
            self.assertIn(text, result.stderr, body)
            self.assertEqual(body, self.env.read_text())

    def test_export_form_of_a_managed_key_is_rewritten_in_place(self) -> None:
        self.env.write_text("export FORGECOMMAND_PUBLISH_PORT=9000\nFOO=bar\n")
        self.assertEqual(0, self.apply("--port", "8794").returncode)
        self.assertEqual(1, sum(1 for line in self.lines() if "FORGECOMMAND_PUBLISH_PORT" in line))
        self.assertIn("FOO=bar", self.lines())

    def test_state_volume_from_the_old_env_beside_compose_yaml_is_carried_over(self) -> None:
        (self.repo / "deploy" / "compose" / ".env").write_text("FORGECOMMAND_STATE_VOLUME=restored_volume\n")
        result = self.plan("--port", "8794")
        self.assertIn("FORGECOMMAND_STATE_VOLUME=restored_volume", result.stdout)
        self.assertIn("carried over from deploy/compose/.env", result.stdout)
        self.assertEqual(0, self.apply("--port", "8794").returncode)
        self.assertIn("FORGECOMMAND_STATE_VOLUME=restored_volume", self.lines())
        self.assertEqual("FORGECOMMAND_STATE_VOLUME=restored_volume\n", (self.repo / "deploy" / "compose" / ".env").read_text())

    def test_unknown_compose_file_entries_are_kept(self) -> None:
        self.env.write_text("COMPOSE_FILE=deploy/compose/compose.yaml:my/extra.yaml\n")
        self.assertEqual(0, self.apply("--overlay", "check-sandbox", "--apparmor", "unconfined").returncode)
        self.assertIn("COMPOSE_FILE=deploy/compose/compose.yaml:deploy/compose/compose.check-sandbox.yaml:my/extra.yaml", self.lines())

    def reapply(self, *options: str, **extra: str) -> subprocess.CompletedProcess[str]:
        for copy in self.repo.glob(".env.before-settings-*"):  # one copy per second; a test that applies several times in a second clears them
            copy.unlink()
        return self.apply(*options, **extra)

    def test_plain_http_is_written_only_when_chosen_and_the_choice_is_printed(self) -> None:
        # ECO-D-087: the default guided path is https only; the plain-http choice is the only thing that writes FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1.
        default_plan = self.plan("--listen", "0.0.0.0:8766")
        self.assertEqual(4, default_plan.returncode, default_plan.stderr)
        self.assertNotIn("FORGECOMMAND_API_ALLOW_PLAIN_HTTP=", default_plan.stdout.replace("FORGECOMMAND_API_ALLOW_PLAIN_HTTP is not set", ""))
        self.assertIn("https only (the default)", default_plan.stdout)
        self.assertIn("--allow-plain-http", default_plan.stdout)
        applied = self.reapply("--listen", "0.0.0.0:8766")
        self.assertEqual(0, applied.returncode, applied.stderr)
        self.assertIn("FORGECOMMAND_API_LISTEN=0.0.0.0:8766", self.lines())
        self.assertFalse([line for line in self.lines() if line.startswith("FORGECOMMAND_API_ALLOW_PLAIN_HTTP")])
        self.assertIn("https only (the default)", applied.stdout)

        plain_plan = self.plan("--listen", "0.0.0.0:8766", "--allow-plain-http")
        self.assertEqual(4, plain_plan.returncode, plain_plan.stderr)
        self.assertIn("FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1", plain_plan.stdout)
        self.assertIn("PLAIN HTTP", plain_plan.stdout)
        self.assertIn("not encrypted", plain_plan.stdout)
        applied = self.reapply("--allow-plain-http")  # starts from what .env holds: the listen address is kept
        self.assertEqual(0, applied.returncode, applied.stderr)
        self.assertIn("PLAIN HTTP", applied.stdout)
        self.assertEqual(["FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1"], [line for line in self.lines() if line.startswith("FORGECOMMAND_API_ALLOW_PLAIN_HTTP")])
        self.assertIn("FORGECOMMAND_API_LISTEN=0.0.0.0:8766", self.lines())
        shown = self.run_script("show")
        self.assertIn("FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1", shown.stdout)

        # Going back: --unset allow-plain-http, and removing the listener removes the choice with it.
        self.assertEqual(0, self.reapply("--unset", "allow-plain-http").returncode)
        self.assertFalse([line for line in self.lines() if line.startswith("FORGECOMMAND_API_ALLOW_PLAIN_HTTP")])
        self.assertEqual(0, self.reapply("--allow-plain-http").returncode)
        self.assertEqual(0, self.reapply("--unset", "listen").returncode)
        self.assertFalse([line for line in self.lines() if line.startswith(("FORGECOMMAND_API_ALLOW_PLAIN_HTTP", "FORGECOMMAND_API_LISTEN"))])

    def test_plain_http_without_a_listener_or_with_another_value_is_refused(self) -> None:
        result = self.plan("--allow-plain-http")
        self.assertEqual(1, result.returncode)
        self.assertIn("together with --listen", result.stderr)
        self.assertFalse(self.env.exists())
        self.env.write_text("FORGECOMMAND_API_LISTEN=0.0.0.0:8766\nFORGECOMMAND_API_ALLOW_PLAIN_HTTP=true\n")
        result = self.plan()
        self.assertEqual(1, result.returncode)
        self.assertIn("only 1", result.stderr)
        self.assertEqual("FORGECOMMAND_API_LISTEN=0.0.0.0:8766\nFORGECOMMAND_API_ALLOW_PLAIN_HTTP=true\n", self.env.read_text())

    def test_the_plain_choice_that_compose_does_not_resolve_is_rolled_back(self) -> None:
        self.assertEqual(0, self.reapply("--listen", "0.0.0.0:8766").returncode)
        before = self.env.read_text()
        digest = self.digest("--allow-plain-http")
        result = self.run_script("apply", "--confirm", digest, "--allow-plain-http", FAKE_IGNORE="1")
        self.assertEqual(1, result.returncode)
        self.assertEqual(before, self.env.read_text())

    def hosts_lines(self) -> list[str]:
        return [line for line in self.lines() if line.startswith("FORGECOMMAND_API_ALLOW_HOST")]

    def test_allow_host_writes_the_public_name_and_every_later_apply_keeps_it(self) -> None:
        # L-SEC-a2: a plain-http listener behind a reverse proxy answers its public name only when the name is given; settings.sh is the guided way.
        plan = self.plan("--listen", "0.0.0.0:8766", "--allow-plain-http", "--allow-host", "dash.example.test")
        self.assertEqual(4, plan.returncode, plan.stderr)
        self.assertIn("FORGECOMMAND_API_ALLOW_HOST=dash.example.test", plan.stdout)
        applied = self.reapply("--listen", "0.0.0.0:8766", "--allow-plain-http", "--allow-host", "dash.example.test", "--allow-host", "ops.example.test:8443")
        self.assertEqual(0, applied.returncode, applied.stderr)
        self.assertEqual(["FORGECOMMAND_API_ALLOW_HOST=dash.example.test,ops.example.test:8443"], self.hosts_lines())
        self.assertIn("dash.example.test", applied.stdout)
        self.assertIn("FORGECOMMAND_API_ALLOW_HOST=dash.example.test,ops.example.test:8443", self.run_script("show").stdout)
        # upgrade.sh records the new image through `settings.sh plan|apply --image`: the name stays.
        self.assertEqual(0, self.reapply("--image", "forgecommand:newer").returncode)
        self.assertEqual(["FORGECOMMAND_API_ALLOW_HOST=dash.example.test,ops.example.test:8443"], self.hosts_lines())
        self.assertEqual(0, self.reapply("--unset", "allow-host").returncode)
        self.assertEqual([], self.hosts_lines())
        self.assertEqual(0, self.reapply("--allow-host", "dash.example.test").returncode)
        self.assertEqual(0, self.reapply("--unset", "listen").returncode)          # removing the listener removes the name with it
        self.assertEqual([], self.hosts_lines())

    def test_plain_http_without_a_name_says_how_to_add_the_proxy_name(self) -> None:
        plan = self.plan("--listen", "0.0.0.0:8766", "--allow-plain-http")
        self.assertIn("--allow-host NAME", plan.stdout)

    def test_allow_host_that_is_not_a_host_name_or_has_no_listener_is_refused(self) -> None:
        for options, text in (
            (("--allow-host", "dash.example.test"), "together with --listen"),
            (("--listen", "0.0.0.0:8766", "--allow-host", "https://dash.example.test/"), "not a host name"),
            (("--listen", "0.0.0.0:8766", "--allow-host", "a,b c"), "not a host name"),
            (("--listen", "0.0.0.0:8766", "--allow-host", "dash.example.test:99999"), "not a host name"),
        ):
            result = self.plan(*options)
            self.assertEqual(1, result.returncode, options)
            self.assertIn(text, result.stderr, options)
            self.assertIn("What to do:", result.stderr)
        self.assertFalse(self.env.exists())

    def test_a_name_compose_does_not_resolve_is_rolled_back(self) -> None:
        self.assertEqual(0, self.reapply("--listen", "0.0.0.0:8766").returncode)
        before = self.env.read_text()
        digest = self.digest("--allow-host", "dash.example.test")
        result = self.run_script("apply", "--confirm", digest, "--allow-host", "dash.example.test", FAKE_IGNORE="1")
        self.assertEqual(1, result.returncode)
        self.assertIn("FORGECOMMAND_API_ALLOW_HOST: dash.example.test", result.stderr)
        self.assertEqual(before, self.env.read_text())

    def test_compose_file_passes_the_name_and_marks_the_compose_install(self) -> None:
        text = (ROOT / "deploy" / "compose" / "compose.yaml").read_text()
        self.assertIn("FORGECOMMAND_API_ALLOW_HOST: ${FORGECOMMAND_API_ALLOW_HOST:-}", text)
        self.assertIn('FORGECOMMAND_COMPOSE: "1"', text)

    def test_run_from_the_wrong_folder_is_refused(self) -> None:
        other = self.tmp / "other"
        other.mkdir()
        result = subprocess.run(["sh", str(SCRIPT), "plan"], cwd=other, env={"PATH": os.environ["PATH"], "HOME": str(self.tmp)}, text=True, capture_output=True, timeout=60, check=False)
        self.assertEqual(1, result.returncode)
        self.assertIn("was not found in this folder", result.stderr)

    def test_the_guided_step_offers_the_memory_limit_and_names_the_default(self) -> None:
        plain = self.plan()
        self.assertIn("--memory-limit", plain.stdout)
        self.assertIn("4g", plain.stdout)
        result = self.apply("--memory-limit", "6g")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("FORGECOMMAND_MEMORY_LIMIT=6g", self.env.read_text())
        removed = self.apply("--unset", "memory-limit")
        self.assertEqual(0, removed.returncode, removed.stderr)
        self.assertNotIn("FORGECOMMAND_MEMORY_LIMIT", self.env.read_text())

    def test_a_memory_limit_that_compose_would_misread_is_refused(self) -> None:
        for bad in ("lots", "2 g", "0g", "-1g"):
            result = self.plan("--memory-limit", bad)
            self.assertEqual(1, result.returncode, bad)
            self.assertIn("Nothing was changed", result.stderr)

    def test_the_compose_file_names_the_guided_step_not_a_hand_edit(self) -> None:
        compose = (ROOT / "deploy" / "compose" / "compose.yaml").read_text()
        comment = next(line for line in compose.splitlines() if "FORGECOMMAND_MEMORY_LIMIT" in line and line.strip().startswith("#"))
        self.assertIn("settings.sh", comment)
        self.assertNotIn("in .env", comment)
        self.assertIn("FORGECOMMAND_MEMORY_LIMIT:-4g", compose)


if __name__ == "__main__":
    unittest.main()
