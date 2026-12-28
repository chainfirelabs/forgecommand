"""deploy/compose/restore.sh: the guided container restore, run against a fake ``docker`` on PATH that logs every call."""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from forgecommand.backups import KEEP_BESIDE_PATHS

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "compose" / "restore.sh"
DIGEST = "a" * 64
FAKE_DOCKER = r'''#!/bin/sh
# Fake docker: logs argv (one line per call) and answers from FAKE_* settings.
printf '%s\n' "$*" | tr '\n' ' ' | sed 's/ *$//' >> "$FAKE_DIR/log"; echo >> "$FAKE_DIR/log"
case "$1" in
  compose)
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        ps) [ "${FAKE_NO_CONTAINER:-0}" = 1 ] || echo cid123; exit 0 ;;
        up) [ -f "$FAKE_ENV_FILE" ] && cp "$FAKE_ENV_FILE" "$FAKE_DIR/env_at_up"; exit "${FAKE_UP_RC:-0}" ;;
        stop) exit "${FAKE_STOP_RC:-0}" ;;
        config) name=$(sed -n 's/^FORGECOMMAND_STATE_VOLUME=//p' "$FAKE_ENV_FILE" 2>/dev/null | tail -n 1)
                printf 'name: x\nvolumes:\n  forgecommand-state:\n    name: %s\n' "${FAKE_CONFIG_NAME:-$name}"; exit 0 ;;
      esac
      shift
    done
    exit 0 ;;
  inspect)
    case "$*" in
      *Mounts*) echo "$FAKE_SOURCE_MOUNT" ;;
      *Config.Image*) echo "example.test/forgecommand:1" ;;
      *config_files*) echo "${FAKE_CONFIG_FILES:-}" ;;
      *Labels*) echo "${FAKE_PROJECT:-forgecommand}" ;;
    esac
    exit 0 ;;
  volume)
    case "$2" in
      inspect) grep -qx "$3" "$FAKE_DIR/volumes"; exit $? ;;
      create) for last; do :; done; echo "$last" >> "$FAKE_DIR/volumes"; echo "$last" ;;
      rm) grep -vx "$3" "$FAKE_DIR/volumes" > "$FAKE_DIR/volumes.new" || true; mv "$FAKE_DIR/volumes.new" "$FAKE_DIR/volumes" ;;
    esac ;;
  run)
    case "$*" in
      # The real CLI prints a readable plan (digest shortened, full digest only on the "restore apply" line); --json gives the JSON form.
      *"restore plan"*)
        case "$*" in
          *"--json"*) if [ "${FAKE_PLAN_NO_DIGEST:-0}" = 1 ]; then printf '{\n  "starts_emergency_stopped": true\n}\n'
                      else printf '{\n  "config_included": %s,\n  "plan_digest": "%s",\n  "starts_emergency_stopped": true\n}\n' "${FAKE_PLAN_CONFIG:-false}" "$FAKE_DIGEST"; fi ;;
          *) printf 'Plan digest: %s...\n\nWhat to do next:\n  1. forgecommand restore apply --confirm %s\n(Result not logged: OSError: [Errno 30] Read-only file system: /source/.runtime/logs)\n' "$(echo "$FAKE_DIGEST" | cut -c1-12)" "$FAKE_DIGEST" ;;
        esac ;;
      *"restore apply"*) echo 'Restored into: /var/lib/forgecommand'; echo '(Result not logged: OSError: [Errno 30] Read-only file system: /source/.runtime/logs)'; exit "${FAKE_APPLY_RC:-0}" ;;
      *"config: none"*) echo "${FAKE_CONFIG_OUT:-config: carried from the old volume}"; exit "${FAKE_CONFIG_RC:-0}" ;;
      *"cp -a"*) exit "${FAKE_CARRY_RC:-0}" ;;
      *) printf 'state/credential-key\ndocuments\n' ;;
    esac ;;
esac
exit 0
'''


class RestoreScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="fc-restore-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        fake = self.bin / "docker"
        fake.write_text(FAKE_DOCKER)
        fake.chmod(0o755)
        self.dir = self.tmp / "fake"
        self.dir.mkdir()
        (self.dir / "volumes").write_text("forgecommand_forgecommand-state\nforgecommand_forgecommand-projects\nolder-volume\n")
        self.compose_dir = self.tmp / "compose"
        self.compose_dir.mkdir()
        (self.compose_dir / "compose.yaml").write_text("name: x\n")
        self.env_file = self.compose_dir / ".env"
        self.extra_env: dict[str, str] = {}

    def run_script(self, *args: str, **extra: str) -> subprocess.CompletedProcess[str]:
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.tmp), "FAKE_DIR": str(self.dir), "FAKE_ENV_FILE": str(self.env_file),
               "FAKE_SOURCE_MOUNT": "forgecommand_forgecommand-state", "FAKE_DIGEST": DIGEST}
        env.update(self.extra_env)
        env.update(extra)
        return subprocess.run(["sh", str(SCRIPT), *args], cwd=self.tmp, env=env, text=True, capture_output=True, timeout=60, check=False)

    @property
    def compose_args(self) -> list[str]:
        return ["--", "-f", str(self.compose_dir / "compose.yaml")]

    def log(self) -> list[str]:
        path = self.dir / "log"
        return path.read_text().splitlines() if path.exists() else []

    def volumes(self) -> list[str]:
        return (self.dir / "volumes").read_text().split()

    def index(self, needle: str, after: int = -1) -> int:
        for position, line in enumerate(self.log()):
            if position > after and needle in line:
                return position
        self.fail(f"no call containing {needle!r} after {after} in {self.log()}")

    def apply(self, *extra: str, **env: str) -> subprocess.CompletedProcess[str]:
        return self.run_script("apply", "--backup", "forgecommand-backup_1", "--confirm", DIGEST, *extra, *self.compose_args, **env)

    def test_script_is_executable_posix_sh_with_usage(self) -> None:
        self.assertTrue(SCRIPT.stat().st_mode & stat.S_IXUSR)
        self.assertEqual("#!/bin/sh", SCRIPT.read_text().splitlines()[0])
        result = self.run_script("-h")
        self.assertEqual(0, result.returncode)
        self.assertIn("restore.sh apply", result.stdout)
        self.assertEqual([], self.log())

    def test_apply_runs_in_the_contracted_order(self) -> None:
        self.env_file.write_text("A=1\n")
        result = self.apply()
        self.assertEqual(0, result.returncode, result.stderr)
        stop = self.index(" stop forgecommand")
        create = self.index("volume create", stop)
        restore = self.index("restore apply", create)
        config = self.index("config: none", restore)
        carry = self.index("chmod 0700 /target/.runtime", config)
        up = self.index(" up -d", carry)
        self.assertLess(stop, create)
        self.assertTrue((self.dir / "env_at_up").read_text().count("FORGECOMMAND_STATE_VOLUME=forgecommand_forgecommand-state-restored-"), "the .env is written before up")
        self.assertGreater(up, carry)
        self.assertIn("clear-emergency-stop", result.stdout)
        self.assertNotIn("clear-emergency-stop", "\n".join(self.log()))
        self.assertIn("forgecommand_forgecommand-state-restored-", self.log()[create])
        self.assertIn("com.docker.compose.project=forgecommand", self.log()[create])

    def test_source_is_read_only_and_nothing_else_is_removed(self) -> None:
        self.apply()
        runs = [line for line in self.log() if line.startswith("run ")]
        self.assertGreaterEqual(len(runs), 2)
        for line in runs:
            self.assertIn("forgecommand_forgecommand-state:/source:ro", line)
            self.assertNotIn("forgecommand_forgecommand-state:/source ", line)
        joined = "\n".join(self.log())
        self.assertNotIn("volume rm", joined)
        self.assertNotIn("down", joined)
        self.assertIn("--entrypoint forgecommand", next(line for line in runs if "restore apply" in line))
        self.assertIn("--user 10001:10001", next(line for line in runs if "cp -a" in line))

    def test_apply_failure_removes_only_the_volume_this_run_created(self) -> None:
        result = self.apply(FAKE_APPLY_RC="3")
        self.assertNotEqual(0, result.returncode)
        removed = [line for line in self.log() if line.startswith("volume rm")]
        self.assertEqual(1, len(removed))
        self.assertIn("forgecommand_forgecommand-state-restored-", removed[0])
        self.assertEqual(["forgecommand_forgecommand-state", "forgecommand_forgecommand-projects", "older-volume"], self.volumes())
        self.assertIn("Why it matters", result.stderr)
        self.assertFalse(any("cp -a" in line or " up " in line for line in self.log()))
        self.assertFalse(self.env_file.exists())

    def test_refuses_when_the_environment_variable_is_set(self) -> None:
        result = self.apply(FORGECOMMAND_STATE_VOLUME="other")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("FORGECOMMAND_STATE_VOLUME", result.stderr)
        self.assertFalse(any(" stop " in line for line in self.log()))

    def test_refuses_a_symlinked_env_file(self) -> None:
        target = self.tmp / "real.env"
        target.write_text("A=1\n")
        self.env_file.symlink_to(target)
        result = self.apply()
        self.assertNotEqual(0, result.returncode)
        self.assertIn("symbolic link", result.stderr)
        self.assertEqual("A=1\n", target.read_text())
        self.assertFalse(any(" stop " in line for line in self.log()))

    def test_refuses_when_the_new_volume_name_exists(self) -> None:
        fake_date = self.bin / "date"
        fake_date.write_text("#!/bin/sh\necho 20260101000000\n")
        fake_date.chmod(0o755)
        with (self.dir / "volumes").open("a") as handle:
            handle.write("forgecommand_forgecommand-state-restored-20260101000000\n")
        result = self.apply()
        self.assertNotEqual(0, result.returncode)
        self.assertIn("already exists", result.stderr)
        self.assertFalse(any(" stop " in line or "volume create" in line for line in self.log()))

    def test_refuses_an_unknown_source_volume(self) -> None:
        result = self.apply("--source-volume", "no-such-volume")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("not known to Docker", result.stderr)
        self.assertFalse(any(" stop " in line or "volume create" in line for line in self.log()))

    def test_env_file_keeps_other_lines_and_the_previous_copy(self) -> None:
        self.env_file.write_text("# keep me\nFORGECOMMAND_PUBLISH_PORT=9000\nFORGECOMMAND_STATE_VOLUME=old\nB=two words\n")
        self.assertEqual(0, self.apply().returncode)
        lines = self.env_file.read_text().splitlines()
        new = [line for line in lines if line.startswith("FORGECOMMAND_STATE_VOLUME=")]
        self.assertEqual(1, len(new))
        self.assertTrue(new[0].startswith("FORGECOMMAND_STATE_VOLUME=forgecommand_forgecommand-state-restored-"))
        self.assertEqual(["# keep me", "FORGECOMMAND_PUBLISH_PORT=9000", "B=two words"], [line for line in lines if not line.startswith("FORGECOMMAND_STATE_VOLUME=")])
        backups = list(self.compose_dir.glob(".env.before-restore-*"))
        self.assertEqual(1, len(backups))
        self.assertIn("FORGECOMMAND_STATE_VOLUME=old", backups[0].read_text())

    def test_with_compose_file_in_the_root_env_plain_compose_is_used_and_that_env_is_rewritten(self) -> None:
        root_env = self.tmp / ".env"
        root_env.write_text("COMPOSE_FILE=deploy/compose/compose.yaml:deploy/compose/compose.check-sandbox.yaml\nFORGECOMMAND_PUBLISH_PORT=8794\n")
        result = self.run_script("apply", "--backup", "forgecommand-backup_1", "--confirm", DIGEST, FAKE_ENV_FILE=str(root_env))
        self.assertEqual(0, result.returncode, result.stderr)
        compose_calls = [line for line in self.log() if line.startswith("compose")]
        self.assertTrue(compose_calls)
        self.assertFalse([line for line in compose_calls if " -f " in f" {line} "], compose_calls)
        text = root_env.read_text()
        self.assertIn("COMPOSE_FILE=deploy/compose/compose.yaml:deploy/compose/compose.check-sandbox.yaml", text)
        self.assertIn("FORGECOMMAND_PUBLISH_PORT=8794", text)
        self.assertEqual(1, text.count("FORGECOMMAND_STATE_VOLUME=forgecommand_forgecommand-state-restored-"))
        self.assertFalse(self.env_file.exists())

    def test_without_a_compose_file_setting_the_default_is_still_the_file_beside_compose_yaml(self) -> None:
        result = self.default_files(str(self.tmp / "deploy" / "compose" / "compose.yaml"), "plan", "--backup", "forgecommand-backup_1")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue([line for line in self.log() if line.startswith("compose") and "-f deploy/compose/compose.yaml" in line])

    def test_env_file_is_created_when_absent(self) -> None:
        self.assertEqual(0, self.apply().returncode)
        self.assertEqual(1, self.env_file.read_text().count("FORGECOMMAND_STATE_VOLUME="))
        self.assertEqual([], list(self.compose_dir.glob(".env.before-restore-*")))

    def test_env_file_without_the_key_gets_it_added(self) -> None:
        self.env_file.write_text("A=1")
        self.assertEqual(0, self.apply().returncode)
        lines = self.env_file.read_text().splitlines()
        self.assertEqual("A=1", lines[0])
        self.assertTrue(lines[1].startswith("FORGECOMMAND_STATE_VOLUME="))

    def test_use_volume_switches_an_existing_volume_only(self) -> None:
        self.env_file.write_text("A=1\n")
        result = self.run_script("use-volume", "older-volume", *self.compose_args)
        self.assertEqual(0, result.returncode, result.stderr)
        joined = "\n".join(self.log())
        self.assertNotIn("volume create", joined)
        self.assertNotIn("volume rm", joined)
        self.assertEqual(["A=1", "FORGECOMMAND_STATE_VOLUME=older-volume"], self.env_file.read_text().splitlines())
        self.assertLess(self.index(" stop forgecommand"), self.index(" up -d"))
        self.assertEqual(1, len(list(self.compose_dir.glob(".env.before-restore-*"))))

    def test_use_volume_requires_an_existing_volume_and_the_same_refusals(self) -> None:
        result = self.run_script("use-volume", "missing-volume", *self.compose_args)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("does not exist", result.stderr)
        self.assertFalse(any(" stop " in line for line in self.log()))
        result = self.run_script("use-volume", "older-volume", *self.compose_args, FORGECOMMAND_STATE_VOLUME="x")
        self.assertNotEqual(0, result.returncode)
        self.assertFalse(self.env_file.exists())

    def test_no_carry_lists_the_items_and_copies_nothing(self) -> None:
        result = self.apply("--no-carry")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertFalse(any("chmod 0700 /target/.runtime" in line for line in self.log()))
        for item in KEEP_BESIDE_PATHS:
            self.assertIn(f"  - {item}", result.stdout)

    def test_plan_is_read_only_and_prints_the_apply_command(self) -> None:
        result = self.run_script("plan", "--backup", "forgecommand-backup_1", "--expected-sha256", "b" * 64, *self.compose_args)
        self.assertEqual(0, result.returncode, result.stderr)
        joined = "\n".join(self.log())
        for forbidden in (" stop ", "volume create", "volume rm", " up "):
            self.assertNotIn(forbidden, joined)
        self.assertIn(f"--confirm {DIGEST}", result.stdout)
        self.assertIn("state/credential-key", result.stdout)
        self.assertIn("forgecommand_forgecommand-state-restored-", result.stdout)
        self.assertIn("forgecommand_forgecommand-state:/source:ro", self.log()[-2])

    def test_help_names_the_manifest_sha256_and_the_unverified_config_flag(self) -> None:
        result = self.run_script("-h")
        self.assertIn("manifest SHA-256", result.stdout)
        self.assertIn("--accept-unverified-config", result.stdout)

    def test_apply_passes_the_manifest_sha256_and_the_unverified_config_flag_to_restore_apply(self) -> None:
        manifest = "b" * 64
        result = self.apply("--expected-sha256", manifest, "--accept-unverified-config")
        self.assertEqual(0, result.returncode, result.stderr)
        (call,) = [line for line in self.log() if "restore apply" in line]
        self.assertIn(f"--expected-sha256 {manifest}", call)
        self.assertIn("--accept-unverified-config", call)

    def test_apply_without_the_flag_never_passes_it(self) -> None:
        result = self.apply("--expected-sha256", "b" * 64)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertNotIn("--accept-unverified-config", "\n".join(self.log()))

    def test_plan_keeps_the_flag_in_the_apply_command_it_prints_but_never_passes_it_to_restore_plan(self) -> None:
        result = self.run_script("plan", "--backup", "forgecommand-backup_1", "--expected-sha256", "b" * 64, "--accept-unverified-config", *self.compose_args)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertNotIn("--accept-unverified-config", "\n".join(line for line in self.log() if "restore plan" in line))
        (hint,) = [line for line in result.stdout.splitlines() if " apply --backup " in line]
        self.assertIn("--accept-unverified-config", hint)

    def test_a_bad_checksum_names_the_manifest_sha256_to_copy(self) -> None:
        result = self.run_script("plan", "--backup", "forgecommand-backup_1", "--expected-sha256", "xyz", *self.compose_args)
        self.assertEqual(1, result.returncode)
        self.assertIn("manifest_sha256", result.stderr)

    def test_backup_accepts_the_full_path_inside_the_backups_folder_or_just_the_name(self) -> None:
        folder = self.tmp / "backups"
        folder.mkdir()
        for given in (str(folder / "forgecommand-backup_1"), "forgecommand-backup_1"):
            result = self.run_script("plan", "--backup", given, "--backup-dir", str(folder), *self.compose_args)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn("/backups/forgecommand-backup_1", "\n".join(self.log()))
        inside = self.run_script("plan", "--backup", "/var/lib/forgecommand/.runtime/backups/forgecommand-backup_1", *self.compose_args)
        self.assertEqual(0, inside.returncode, inside.stderr)

    def test_backup_path_outside_the_backups_location_is_refused_in_plain_words(self) -> None:
        folder = self.tmp / "backups"
        folder.mkdir()
        for args in (("--backup", "/etc/forgecommand-backup_1", "--backup-dir", str(folder)), ("--backup", "/srv/other/forgecommand-backup_1")):
            self.log().clear()
            result = self.run_script("plan", *args, *self.compose_args)
            self.assertEqual(1, result.returncode)
            self.assertIn("is not inside the backups", result.stderr)
            self.assertIn("Why it matters", result.stderr)
            self.assertIn("What to do", result.stderr)
            self.assertEqual([], self.log())

    def test_help_says_backup_takes_a_name_or_a_full_path(self) -> None:
        self.assertIn("full path", self.run_script("-h").stdout)

    def test_plan_digest_comes_from_the_json_form_not_the_readable_text(self) -> None:
        # r3 real run: the readable plan shows the digest shortened ("dc86e4792cde..."); only --json holds the whole value.
        result = self.run_script("plan", "--backup", "forgecommand-backup_1", *self.compose_args)
        self.assertEqual(0, result.returncode, result.stderr)
        plans = [line for line in self.log() if "restore plan" in line]
        self.assertEqual(2, len(plans))
        self.assertNotIn("--json", plans[0])
        self.assertIn("--json --root /source restore plan", plans[1])
        self.assertIn(f"--confirm {DIGEST} --", result.stdout)
        self.assertNotIn("--confirm DIGEST", result.stdout)

    def test_plan_stops_when_the_json_plan_has_no_digest(self) -> None:
        result = self.run_script("plan", "--backup", "forgecommand-backup_1", *self.compose_args, FAKE_PLAN_NO_DIGEST="1")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("digest was not found", result.stderr)
        self.assertNotIn("restore apply --backup", result.stdout)

    def test_the_read_only_log_note_is_replaced_by_a_plain_one_in_plan_and_apply(self) -> None:
        # r3 real run: with the source mounted read-only the product prints "(Result not logged: OSError ... Read-only file system ...)".
        plan = self.run_script("plan", "--backup", "forgecommand-backup_1", *self.compose_args)
        self.assertNotIn("Result not logged", plan.stdout)
        self.assertIn("read-only", plan.stdout)
        applied = self.apply()
        self.assertEqual(0, applied.returncode, applied.stderr)
        self.assertNotIn("Result not logged", applied.stdout)
        self.assertIn("Restored into: /var/lib/forgecommand", applied.stdout)

    def test_carry_makes_the_runtime_folder_private(self) -> None:
        # r3 real run: restore apply left .runtime at 0755 (a parent folder made with the default mode); the carry step sets 0700.
        self.assertEqual(0, self.apply().returncode)
        carry = next(line for line in self.log() if "chmod 0700 /target/.runtime" in line)
        self.assertIn("chmod 0700 /target/.runtime", carry)

    def test_carry_list_is_the_one_in_backups_py_and_adds_the_missing_items(self) -> None:
        # P11-03: one list; restore.sh, the restore plan, the Kubernetes step and the guides carry the same paths.
        text = SCRIPT.read_text()
        listed = next(line for line in text.splitlines() if line.startswith("CARRY_ITEMS=")).split('"')[1].split()
        self.assertEqual(list(KEEP_BESIDE_PATHS), listed)
        for needed in (".runtime/state/keys", ".runtime/backups", ".runtime/setting-change", ".runtime/repo-add", "agent-program"):
            self.assertIn(needed, listed)
        for doc in ("docs/guides/install-kubernetes.md", "docs/guides/install-container.md"):
            lists = [m.split(";", 1)[0].split() for m in re.findall(r"for item in ([^\n]*)", (ROOT / doc).read_text())]
            self.assertTrue(lists, doc)
            for found in lists:
                self.assertEqual(list(KEEP_BESIDE_PATHS), found, doc)

    def test_apply_carries_config_before_the_items_and_never_over_a_restored_file(self) -> None:
        # P11-02: a backup made without --include-config holds no config/; the old volume's config/ is carried, and the controller is only started after.
        result = self.apply()
        self.assertEqual(0, result.returncode, result.stderr)
        config = next(line for line in self.log() if "config: none" in line)
        self.assertIn("/target/config/controller.json", config)                      # the restore's own controller.json wins
        self.assertIn('[ -e "/target/config/$(basename "$entry")" ] && continue', config)   # never over a restored entry
        self.assertIn("--volume forgecommand_forgecommand-state:/source:ro", config)
        self.assertLess(self.index("config: none"), self.index(" up -d"))
        self.assertIn("config: carried from the old volume", result.stdout)

    def test_apply_stops_before_starting_when_neither_has_a_controller_json(self) -> None:
        for extra in ((), ("--no-carry",)):
            self.log().clear()
            (self.dir / "volumes").write_text("forgecommand_forgecommand-state\nolder-volume\n")
            result = self.apply(*extra, FAKE_CONFIG_RC="3", FAKE_CONFIG_OUT="config: none")
            self.assertEqual(1, result.returncode, extra)
            self.assertIn("neither the backup nor the source volume", result.stderr)
            self.assertIn("backup create --include-config", result.stderr)
            self.assertIn("Why it matters", result.stderr)
            self.assertIn("What to do", result.stderr)
            self.assertFalse(any(" up -d" in line for line in self.log()), extra)
            self.assertFalse(any("volume rm" in line for line in self.log()), "the restored volume is kept")
            self.assertFalse(self.env_file.exists(), "Compose is not switched")

    def test_plan_says_where_the_configuration_will_come_from(self) -> None:
        carried = self.run_script("plan", "--backup", "forgecommand-backup_1", *self.compose_args)
        self.assertIn("config/ is carried from the source volume", carried.stdout)
        held = self.run_script("plan", "--backup", "forgecommand-backup_1", *self.compose_args, FAKE_PLAN_CONFIG="true")
        self.assertIn("restored from the backup", held.stdout)

    def test_backup_dir_with_a_space_colon_or_glob_character_is_refused(self) -> None:
        for name in ("with space", "with:colon", "glob*", "glob?", "glob[x"):
            folder = self.tmp / name
            folder.mkdir()
            result = self.run_script("plan", "--backup", "b1", "--backup-dir", str(folder), *self.compose_args)
            self.assertNotEqual(0, result.returncode, name)
            self.assertIn("contains a space, a colon", result.stderr, name)
            self.assertIn("Why it matters", result.stderr)
        self.assertEqual([], self.log())

    def test_env_forms_compose_reads_but_the_script_does_not_rewrite_are_refused(self) -> None:
        # Compose also reads "KEY: value" and a bare "KEY"; replacing only the "=" forms could leave Compose on the old volume.
        for line in ("FORGECOMMAND_STATE_VOLUME: old", "export FORGECOMMAND_STATE_VOLUME : old", "FORGECOMMAND_STATE_VOLUME", "  export  FORGECOMMAND_STATE_VOLUME"):
            self.env_file.write_text(f"A=1\n{line}\n")
            for command in (("apply", "--backup", "forgecommand-backup_1", "--confirm", DIGEST), ("use-volume", "older-volume")):
                result = self.run_script(*command, *self.compose_args)
                self.assertNotEqual(0, result.returncode, line)
                self.assertIn("line 2 of", result.stderr)
                self.assertIn("Nothing was changed", result.stderr)
            self.assertEqual(f"A=1\n{line}\n", self.env_file.read_text())
        self.assertFalse(any(" stop " in line or "volume create" in line for line in self.log()))

    def test_env_comments_and_spaced_equals_are_handled(self) -> None:
        self.env_file.write_text("# FORGECOMMAND_STATE_VOLUME=commented\nFORGECOMMAND_STATE_VOLUME = old\nexport\tFORGECOMMAND_STATE_VOLUME=older\n")
        self.assertEqual(0, self.run_script("use-volume", "older-volume", *self.compose_args).returncode)
        self.assertEqual(["# FORGECOMMAND_STATE_VOLUME=commented", "FORGECOMMAND_STATE_VOLUME=older-volume"], self.env_file.read_text().splitlines())

    def test_a_switch_compose_does_not_honour_puts_the_old_env_back_and_starts_nothing(self) -> None:
        # r3: the rewrite is proved against Compose itself (docker compose config) before anything is started.
        self.env_file.write_text("A=1\n")
        result = self.run_script("use-volume", "older-volume", *self.compose_args, FAKE_CONFIG_NAME="somewhere-else")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("does not resolve the state volume", result.stderr)
        self.assertEqual("A=1\n", self.env_file.read_text())
        self.assertFalse(any(" up " in line for line in self.log()))
        self.assertEqual([], list(self.compose_dir.glob(".env.before-restore-*")))
        self.env_file.unlink()
        self.assertNotEqual(0, self.run_script("use-volume", "older-volume", *self.compose_args, FAKE_CONFIG_NAME="somewhere-else").returncode)
        self.assertFalse(self.env_file.exists())

    def test_backup_dir_is_mounted_read_only(self) -> None:
        backups = self.tmp / "backups"
        backups.mkdir()
        result = self.run_script("plan", "--backup", "b1", "--backup-dir", str(backups), *self.compose_args)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue(any(f"{backups}:/backups:ro" in line for line in self.log()))

    def default_files(self, label: str, *modes: str, **env: str) -> subprocess.CompletedProcess[str]:
        """Run with no `--` arguments and no COMPOSE_FILE; the fake container's Compose file label is `label`."""
        base = self.tmp / "deploy" / "compose"
        base.mkdir(parents=True, exist_ok=True)
        (base / "compose.yaml").write_text("name: forgecommand\n")
        (self.tmp / "overlay-a.yaml").write_text("services: {}\n")
        self.env_file = base / ".env"
        return self.run_script(*modes, FAKE_CONFIG_FILES=label, FAKE_ENV_FILE=str(self.env_file), **env)

    def label_inspects(self) -> list[str]:
        return [line for line in self.log() if "config_files" in line]

    def test_default_files_reuse_the_overlays_the_container_was_started_with(self) -> None:
        overlay = str(self.tmp / "overlay-a.yaml")
        base = str(self.tmp / "deploy" / "compose" / "compose.yaml")
        for modes in (("apply", "--backup", "b1", "--confirm", DIGEST), ("use-volume", "older-volume")):
            (self.dir / "log").unlink(missing_ok=True)
            result = self.default_files(f"{base},{overlay}", *modes)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn(f"Compose files (from the running container): {base}, {overlay}", result.stdout)
            for word in (" stop forgecommand", " up -d"):
                line = next(entry for entry in self.log() if word in entry and entry.startswith("compose"))
                self.assertIn(f"-f {base} -f {overlay}", line)

    def test_default_files_plan_prints_the_files_line(self) -> None:
        overlay = str(self.tmp / "overlay-a.yaml")
        base = str(self.tmp / "deploy" / "compose" / "compose.yaml")
        result = self.default_files(f"{base},{overlay}", "plan", "--backup", "b1")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn(f"Compose files (from the running container): {base}, {overlay}", result.stdout)

    def test_default_files_label_equal_to_base_keeps_the_base_only_arguments(self) -> None:
        base = str(self.tmp / "deploy" / "compose" / "compose.yaml")
        result = self.default_files(base, "apply", "--backup", "b1", "--confirm", DIGEST)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("Compose files: deploy/compose/compose.yaml", result.stdout)
        stop = next(line for line in self.log() if " stop forgecommand" in line)
        self.assertEqual("compose -f deploy/compose/compose.yaml stop forgecommand", stop)

    def test_default_files_no_container_keeps_the_base_arguments(self) -> None:
        result = self.default_files("", "apply", "--backup", "b1", "--confirm", DIGEST, "--source-volume", "older-volume", "--image", "x", FAKE_NO_CONTAINER="1")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([], self.label_inspects())
        self.assertIn("compose -f deploy/compose/compose.yaml stop forgecommand", self.log())

    def test_default_files_missing_overlay_refuses_before_any_stop(self) -> None:
        base = str(self.tmp / "deploy" / "compose" / "compose.yaml")
        result = self.default_files(f"{base},{self.tmp}/gone.yaml", "apply", "--backup", "b1", "--confirm", DIGEST)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("gone.yaml", result.stderr)
        self.assertIn("-- -f FILE1 -f FILE2", result.stderr)
        self.assertIn("COMPOSE_FILE=FILE1:FILE2", result.stderr)
        self.assertFalse(any(" stop " in line or "volume create" in line for line in self.log()))

    def test_default_files_empty_label_or_unsafe_path_refuses(self) -> None:
        base = str(self.tmp / "deploy" / "compose" / "compose.yaml")
        for label in ("", f"{base},{self.tmp}/with space.yaml"):
            (self.dir / "log").unlink(missing_ok=True)
            result = self.default_files(label, "apply", "--backup", "b1", "--confirm", DIGEST)
            self.assertNotEqual(0, result.returncode, label)
            self.assertIn("Nothing was changed", result.stderr)
            self.assertFalse(any(" stop " in line for line in self.log()))

    def test_explicit_arguments_and_compose_file_never_read_the_label(self) -> None:
        self.env_file.write_text("A=1\n")
        self.assertEqual(0, self.apply(FAKE_CONFIG_FILES="x,y").returncode)
        self.assertEqual([], self.label_inspects())
        (self.dir / "log").unlink(missing_ok=True)
        (self.dir / "volumes").write_text("forgecommand_forgecommand-state\n")
        result = self.run_script("apply", "--backup", "b1", "--confirm", DIGEST, COMPOSE_FILE=str(self.compose_dir / "compose.yaml"), FAKE_CONFIG_FILES="x,y")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([], self.label_inspects())


@unittest.skipUnless(shutil.which("docker") and subprocess.run(["docker", "compose", "version"], capture_output=True, check=False).returncode == 0,
                     "docker compose is not available")
class ComposeVolumeNameTests(unittest.TestCase):
    def config(self, *args: str, env: dict[str, str] | None = None, cwd: Path | None = None) -> str:
        environment = {key: value for key, value in os.environ.items() if key not in ("FORGECOMMAND_STATE_VOLUME", "COMPOSE_PROJECT_NAME")}
        environment.update(env or {})
        result = subprocess.run(["docker", "compose", "-f", str(ROOT / "deploy" / "compose" / "compose.yaml"), *args, "config", "--format", "json"],
                                capture_output=True, text=True, env=environment, cwd=cwd or ROOT, timeout=120, check=False)
        self.assertEqual(0, result.returncode, result.stderr)
        return result.stdout

    def test_default_project_and_env_value_names(self) -> None:
        self.assertIn('"name": "forgecommand_forgecommand-state"', self.config())
        self.assertIn('"name": "other_forgecommand-state"', self.config(env={"COMPOSE_PROJECT_NAME": "other"}))
        self.assertIn('"name": "chosen-volume"', self.config(env={"FORGECOMMAND_STATE_VOLUME": "chosen-volume"}))


if __name__ == "__main__":
    unittest.main()
