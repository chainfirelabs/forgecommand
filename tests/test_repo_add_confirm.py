"""``repo add PATH --plan | --confirm DIGEST`` (FC-46m2): a temporary controller root and local git checkouts; no network, no live controller."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, repo_register
from forgecommand.config import Settings
from forgecommand.repositories import RepositoryRegistry

BASE_CONFIG = {
    "schema_version": "1.0", "rollout_mode": "SHADOW", "repository_registry": "config/repositories.json", "policy_profiles": "config/policies.json",
    "retry_policy": "config/retry-policy.json", "omp_executable": "/opt/test/bin/omp", "omp_configuration_root": "/opt/test/omp-config",
    "omp_execution": {"schema_version": "1.0", "transport": "acp", "protocol_version": 1, "sandbox": "bubblewrap", "command_policy": "beta-2.0-v1"},
}
REPO_ROOT = Path(__file__).resolve().parents[1]


def make_checkout(parent: Path, name: str, remote: str = "git@gitlab.example.test:example/{name}.git") -> Path:
    path = parent / name
    path.mkdir()
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True, env=env)
    git("init", "-q", "-b", "main")
    git("-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-q", "--allow-empty", "-m", "start")
    git("remote", "add", "origin", remote.format(name=name))
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    return path


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name) / "root"
        (self.root / "config").mkdir(parents=True)
        (self.root / "config" / "controller.json").write_text(json.dumps(BASE_CONFIG))
        shutil.copy(REPO_ROOT / "config" / "policies.json", self.root / "config" / "policies.json")
        shutil.copy(REPO_ROOT / "config" / "retry-policy.json", self.root / "config" / "retry-policy.json")
        self.registry = self.root / "config" / "repositories.json"
        self.checkouts = Path(self.directory.name) / "checkouts"
        self.checkouts.mkdir()
        self.one = make_checkout(self.checkouts, "alpha")

    def run_cli(self, *words: str) -> tuple[int, dict]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(["--root", str(self.root), "--json", *words])
        text = out.getvalue() or err.getvalue()
        return status, (json.loads(text) if text.strip().startswith("{") else {"raw": text})

    def plan(self, path: Path | None = None, *extra: str) -> dict:
        status, body = self.run_cli("repo", "add", str(path or self.one), "--plan", "--visibility", "private", *extra)
        self.assertEqual(4, status, body)
        return body

    def confirm(self, digest: str, path: Path | None = None, *extra: str) -> tuple[int, dict]:
        return self.run_cli("repo", "add", str(path or self.one), "--confirm", digest, "--visibility", "private", *extra)


class PlanAndConfirm(World):
    def test_plan_then_confirm_writes_exactly_the_planned_bytes(self) -> None:
        plan = self.plan()
        self.assertFalse(self.registry.exists())
        self.assertEqual("example/alpha", plan["repository_id"])
        self.assertEqual("personal_private", plan["entry"]["policy_profile"])
        self.assertEqual("none", plan["entry"]["credential_profile"])
        planned = repo_register.build(repo_register.Settings.from_root(self.root), path=str(self.one), repository_id=None, policy_profile=None, credential_profile=None, provider=None, visibility="private")
        status, body = self.confirm(plan["digest"])
        self.assertEqual(0, status, body)
        self.assertEqual(planned["_after"], self.registry.read_bytes())
        self.assertRegex(Path(body["record"]).parent.name, r"^repo-add_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$")      # FC-NOFILE N1: no digest in the name
        self.assertEqual(plan["digest"], json.loads(Path(body["record"]).read_text())["plan_digest"])
        self.assertEqual(plan["after"]["sha256"], __import__("hashlib").sha256(self.registry.read_bytes()).hexdigest())

    def test_written_registry_loads_and_repo_list_shows_it(self) -> None:
        self.confirm(self.plan()["digest"])
        from forgecommand.controller import Controller
        Controller.from_root(self.root)      # first start: reads the registry and creates the database
        loaded = RepositoryRegistry(self.registry)
        self.assertEqual(["example/alpha"], list(loaded.repositories))
        self.assertEqual(self.one.resolve(), loaded.repositories["example/alpha"].local_checkout)
        status, listing = self.run_cli("repo", "list")
        self.assertEqual(0, status, listing)
        self.assertIn("example/alpha", json.dumps(listing))

    def test_plain_repo_add_still_only_proposes(self) -> None:
        seed = json.dumps({"schema_version": "1.0", "version": "v", "repositories": {}})
        self.registry.write_text(seed)
        status, body = self.run_cli("repo", "add", str(self.one))
        self.assertEqual(0, status, body)
        self.assertEqual("REVIEW_REQUIRED", body["policy_profile"])
        self.assertEqual(seed, self.registry.read_text())

    def test_missing_file_is_created_private(self) -> None:
        self.confirm(self.plan()["digest"])
        self.assertEqual(0o600, stat.S_IMODE(self.registry.stat().st_mode))
        self.assertEqual("1.0", json.loads(self.registry.read_text())["schema_version"])

    def test_existing_file_mode_and_entries_are_kept(self) -> None:
        self.registry.write_text(json.dumps({"schema_version": "1.0", "version": "v1", "repositories": {}}))
        os.chmod(self.registry, 0o640)
        self.confirm(self.plan()["digest"])
        self.assertEqual(0o640, stat.S_IMODE(self.registry.stat().st_mode))
        self.confirm(self.plan(make_checkout(self.checkouts, "beta"))["digest"], self.checkouts / "beta")
        self.assertEqual(["example/alpha", "example/beta"], sorted(json.loads(self.registry.read_text())["repositories"]))

    def test_named_profiles_and_id_are_used(self) -> None:
        plan = self.plan(None, "--id", "example/renamed", "--policy-profile", "internal_reviewed", "--credential-profile", "example_cred")
        self.assertEqual("internal_reviewed", plan["entry"]["policy_profile"])
        self.confirm(plan["digest"], None, "--id", "example/renamed", "--policy-profile", "internal_reviewed", "--credential-profile", "example_cred")
        self.assertIn("example/renamed", json.loads(self.registry.read_text())["repositories"])

    def test_visibility_is_required(self) -> None:
        status, body = self.run_cli("repo", "add", str(self.one), "--plan")
        self.assertEqual(1, status)
        self.assertIn("VISIBILITY", json.dumps(body))

    def test_unknown_policy_profile_is_refused(self) -> None:
        status, body = self.run_cli("repo", "add", str(self.one), "--plan", "--visibility", "private", "--policy-profile", "no_such_profile")
        self.assertEqual(1, status)
        self.assertEqual("POLICY_PROFILE", body["code"] if "code" in body else body["error"]["code"])


class Refusals(World):
    def test_stale_digest_after_file_change(self) -> None:
        plan = self.plan()
        self.registry.write_text(json.dumps({"schema_version": "1.0", "version": "other", "repositories": {}}))
        status, body = self.confirm(plan["digest"])
        self.assertEqual(1, status)
        self.assertIn("PLAN_STALE", json.dumps(body))
        self.assertNotIn("example/alpha", self.registry.read_text())

    def test_stale_digest_after_input_change(self) -> None:
        plan = self.plan()
        status, body = self.confirm(plan["digest"], None, "--credential-profile", "other")
        self.assertEqual(1, status)
        self.assertIn("PLAN_STALE", json.dumps(body))
        self.assertFalse(self.registry.exists())

    def test_malformed_digest(self) -> None:
        status, body = self.confirm("abc")
        self.assertEqual(1, status)
        self.assertIn("DIGEST", json.dumps(body))

    def test_duplicate_id_and_path(self) -> None:
        self.confirm(self.plan()["digest"])
        before = self.registry.read_bytes()
        status, body = self.run_cli("repo", "add", str(self.one), "--plan", "--visibility", "private")
        self.assertEqual(1, status)
        self.assertIn("DUPLICATE_ID", json.dumps(body))
        status, body = self.run_cli("repo", "add", str(self.one), "--plan", "--visibility", "private", "--id", "example/other")
        self.assertEqual(1, status)
        self.assertIn("DUPLICATE_PATH", json.dumps(body))
        self.assertEqual(before, self.registry.read_bytes())

    def test_unknown_fields_and_unparsable_file(self) -> None:
        self.registry.write_text(json.dumps({"schema_version": "1.0", "version": "v", "repositories": {"x/y": {"surprise": 1}}}))
        status, body = self.run_cli("repo", "add", str(self.one), "--plan", "--visibility", "private")
        self.assertEqual(1, status)
        self.assertIn("REGISTRY_UNKNOWN_FIELDS", json.dumps(body))
        self.registry.write_text(json.dumps({"schema_version": "1.0", "extra": 1, "repositories": {}}))
        self.assertIn("REGISTRY_UNKNOWN_FORM", json.dumps(self.run_cli("repo", "add", str(self.one), "--plan", "--visibility", "private")[1]))
        self.registry.write_text("{not json")
        self.assertIn("REGISTRY_UNREADABLE", json.dumps(self.run_cli("repo", "add", str(self.one), "--plan", "--visibility", "private")[1]))
        self.assertEqual("{not json", self.registry.read_text())

    def state_dir(self) -> Path:
        from forgecommand.config import Settings
        return Path(Settings.from_root(self.root).database).parent

    def other_process_takes_lock(self, purpose: str, hold: bool) -> subprocess.Popen | str:
        """Another process (as a starting controller would) tries the controller lock: holds it, or reports the outcome."""
        code = ("import sys, time\n"
                "from forgecommand.controller_lock import ControllerLockHeld, acquire_controller_lock\n"
                "try:\n    lock = acquire_controller_lock(sys.argv[1], purpose=sys.argv[2])\n"
                "except ControllerLockHeld:\n    print('REFUSED', flush=True); sys.exit(0)\n"
                "print('HELD', flush=True)\n"
                "if sys.argv[3] == 'hold':\n    sys.stdin.read()\n")
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
        child = subprocess.Popen(["python3", "-c", code, str(self.state_dir()), purpose, "hold" if hold else "try"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
        line = child.stdout.readline().strip()
        if hold:
            self.assertEqual("HELD", line)
            self.addCleanup(child.stdout.close)
            self.addCleanup(child.wait, 30)
            self.addCleanup(child.stdin.close)
            return child
        child.communicate(timeout=30)
        child.stdout.close()
        return line

    def test_refused_while_a_controller_holds_the_lock(self) -> None:
        plan = self.plan()
        self.state_dir().mkdir(parents=True, exist_ok=True)
        self.other_process_takes_lock("serve", hold=True)
        status, body = self.confirm(plan["digest"])
        self.assertEqual(1, status)
        self.assertIn("NO_CONTROL_SOCKET", json.dumps(body))      # (FC-REPO-ADD-LIVE b2: a serving controller with no control socket)
        self.assertIn("(serve)", json.dumps(body))
        self.assertIn("or start the controller with --control-socket and run this again", json.dumps(body))
        self.assertFalse(self.registry.exists())

    def test_in_a_container_the_refusal_names_the_exec_form_and_the_workstation_wording_is_unchanged(self) -> None:
        plan = self.plan()
        self.state_dir().mkdir(parents=True, exist_ok=True)
        self.other_process_takes_lock("serve", hold=True)
        with patch.dict(os.environ, {"FORGECOMMAND_CONTAINER": "1"}):
            status, body = self.confirm(plan["digest"])
        text = json.dumps(body)
        self.assertEqual(1, status)
        self.assertIn("NO_CONTROL_SOCKET", text)
        self.assertIn("docker compose exec SERVICE forgecommand repo add", text)
        self.assertIn("kubectl exec POD -- forgecommand repo add", text)
        self.assertNotIn("start the controller with --control-socket", text)
        self.assertFalse(self.registry.exists())

    def test_the_plan_names_the_exec_form_only_in_a_container(self) -> None:
        self.assertNotIn("exec", json.dumps(self.plan()["next"]))
        with patch.dict(os.environ, {"FORGECOMMAND_CONTAINER": "1"}):
            self.assertIn("docker compose exec SERVICE forgecommand repo add", json.dumps(self.plan()["next"]))

    def test_a_controller_starting_during_the_write_is_refused_and_the_change_lands(self) -> None:
        # SOL-MAX M-03: the lock is held from the re-plan through the write and read-back, so a controller
        # that starts between the old check and the write can no longer win the race: exactly one side wins.
        plan = self.plan()
        seen: list[str] = []
        real_write = repo_register._write

        def write_while_a_controller_starts(path, data, mode):
            seen.append(self.other_process_takes_lock("serve", hold=False))
            real_write(path, data, mode)
            seen.append(self.other_process_takes_lock("serve", hold=False))

        with patch.object(repo_register, "_write", write_while_a_controller_starts):
            status, body = self.confirm(plan["digest"])
        self.assertEqual(0, status, body)
        self.assertEqual(["REFUSED", "REFUSED"], seen)
        self.assertIn(plan["repository_id"], RepositoryRegistry(self.registry).repositories)
        self.assertEqual("HELD", self.other_process_takes_lock("serve", hold=False))   # released afterwards

    def test_lock_is_released_after_a_refused_confirm(self) -> None:
        plan = self.plan()
        self.registry.write_text(json.dumps({"schema_version": "1.0", "repositories": {}}))
        status, body = self.confirm(plan["digest"])
        self.assertEqual(1, status)
        self.assertIn("PLAN_STALE", json.dumps(body))
        self.assertEqual("HELD", self.other_process_takes_lock("serve", hold=False))

    def test_plan_takes_no_lock(self) -> None:
        self.state_dir().mkdir(parents=True, exist_ok=True)
        self.other_process_takes_lock("serve", hold=True)
        self.plan()

class StoppedControllerPathChecks(World):
    """P12-05: with no controller running, ``repo add`` applies the same path checks the running controller does."""

    def refused(self, path: str) -> str:
        status, body = self.run_cli("repo", "add", path, "--plan", "--visibility", "private")
        self.assertEqual(1, status, body)
        self.assertIn("PATH_NOT_ALLOWED", json.dumps(body))
        return json.dumps(body)

    def register(self, path: Path) -> None:
        digest = self.plan(path)["digest"]
        status, body = self.confirm(digest, path)
        self.assertEqual(0, status, body)

    def test_a_path_through_a_symbolic_link_is_refused(self) -> None:
        link = self.checkouts / "link"
        link.symlink_to(self.one)
        self.assertIn("symbolic link", self.refused(str(link)))

    def test_a_checkout_nested_inside_a_registered_one_is_refused(self) -> None:
        self.register(self.one)
        inner = make_checkout(self.one, "inner")
        self.assertIn("inside the registered checkout", self.refused(str(inner)))

    def test_a_checkout_above_a_registered_one_is_refused(self) -> None:
        big = make_checkout(self.checkouts, "big")
        sub = make_checkout(big, "sub")
        self.register(sub)
        self.assertIn("above the registered checkout", self.refused(str(big)))

    def test_a_checkout_inside_the_controller_root_is_refused(self) -> None:
        inside = make_checkout(self.root, "inside")
        self.assertIn("controller's root folder", self.refused(str(inside)))

    def test_a_relative_path_is_made_absolute_and_the_digest_matches_the_live_plan(self) -> None:
        here = os.getcwd()
        os.chdir(self.checkouts)
        try:
            status, body = self.run_cli("repo", "add", "alpha", "--plan", "--visibility", "private")
        finally:
            os.chdir(here)
        self.assertEqual(4, status, body)
        self.assertIn(f"repo add {self.one} ", json.dumps(body))
        settings = Settings.from_root(self.root)
        live = repo_register.build_live(settings, {"path": str(self.one), "visibility": "private"})
        self.assertEqual(live["digest"], body["digest"])


class ProviderRefusal(World):
    def test_an_unsupported_host_names_the_flag_and_its_choices(self) -> None:
        other = make_checkout(self.checkouts, "beta", remote="git@git.example.test:example/{name}.git")
        status, body = self.run_cli("repo", "add", str(other), "--plan", "--visibility", "private")
        self.assertEqual(1, status, body)
        text = json.dumps(body)
        self.assertIn("PROVIDER", text)
        self.assertIn("add --provider github or --provider gitlab", text)
        self.assertIn("supports only these two providers (github, gitlab)", text)
        self.assertIn("other hosts are not supported yet", text)
        self.assertFalse(self.registry.exists())


# ---- FC-REPO-ADD-LIVE b1b: S3 (hostile checkouts) and S7 (a swap between plan and confirm)
BAD_CONFIGS = {
    "include": "[include]\n\tpath = ../other\n",
    "includeIf": '[includeIf "gitdir:/x/"]\n\tpath = ../other\n',
    "merge driver": '[merge "x"]\n\tdriver = run %A\n',
    "legacy merge driver": "[merge.x]\n\tdriver = run %A\n",
    "filter": '[filter "lfs"]\n\tclean = run\n',
    "diff textconv": '[diff "x"]\n\ttextconv = run\n',
    "diff command": '[diff "x"]\n\tcommand = run\n',
    "diff external": "[diff]\n\texternal = run\n",
    "sshCommand, mixed case": "[CoRe]\n\tSSHCommand = run\n",
    "gitProxy": "[core]\n\tgitProxy = run\n",
    "fsmonitor": "[core]\n\tfsmonitor = run\n",
    "hooksPath": "[core]\n\thooksPath = /x\n",
    "askPass": "[core]\n\taskPass = run\n",
    "editor": "[core]\n\teditor = run\n",
    "pager": "[core]\n\tpager = run\n",
    "sequence editor": "[sequence]\n\teditor = run\n",
    "credential": '[credential "https://example.test"]\n\thelper = run\n',
    "remote uploadpack": '[remote "origin"]\n\tuploadpack = run\n',
    "remote receivepack": '[remote "origin"]\n\treceivepack = run\n',
    "uploadpack": "[uploadpack]\n\tpackObjectsHook = run\n",
    "receive": "[receive]\n\tdenyCurrentBranch = ignore\n",
    "gpg program": "[gpg]\n\tprogram = run\n",
    "gpg sub program": '[gpg "ssh"]\n\tprogram = run\n',
    "alternateRefsCommand": "[core]\n\talternateRefsCommand = run\n",
    "unknown program-like key": '[tool "x"]\n\tCmd = run\n',
    "key on the header's line": "[core] fsmonitor = run\n",
    "key after a quoted continuation": '[x]\n\ta = "b \\\n c"\n[core]\n\tfsmonitor = run\n',
    "unparseable line": "this is not a setting\n",
    "unclosed header": "[core\n",
    "unclosed quote": '[x]\n\ta = "b\n',
    "unknown escape": "[x]\n\ta = \\q\n",
    "header with a stray part": "[a b]\n",
    "a lone carriage return": "[x]\r\ta = b\n",
    "a NUL": "[x]\n\ta = b\0\n",
    "not UTF-8": "[x]\n\ta = \udcff\n",
}


class HostileCheckouts(World):
    """S3: the layout and ``.git/config`` are judged in Python; every refusal below happens with zero Git calls."""

    def refused_without_git(self, path: Path, words: str, code: str = "CHECKOUT_LAYOUT", *extra: str) -> None:
        with patch("forgecommand.gitops.GitCoordinator._git", side_effect=AssertionError("git ran")) as git, patch("forgecommand.gitops.GitCoordinator._run_hardened", side_effect=AssertionError("git ran")) as hardened:
            status, body = self.run_cli("repo", "add", str(path), "--plan", "--visibility", "private", *extra)
            confirm_status, confirm_body = self.run_cli("repo", "add", str(path), "--confirm", "0" * 64, "--visibility", "private", *extra)
        text = json.dumps(body)
        self.assertEqual(1, status, body)
        self.assertEqual(1, confirm_status, confirm_body)
        self.assertIn(code, text)
        self.assertIn(words, text)
        self.assertIn(code, json.dumps(confirm_body))
        git.assert_not_called()
        hardened.assert_not_called()
        self.assertFalse(self.registry.exists())

    def append_config(self, text: str, path: Path | None = None) -> None:
        with open((path or self.one) / ".git" / "config", "ab") as handle:
            handle.write(text.encode("utf-8", "surrogateescape"))

    def test_the_clean_checkout_is_accepted(self) -> None:
        self.assertEqual("example/alpha", self.plan()["repository_id"])

    def test_dot_git_must_be_a_real_directory(self) -> None:
        missing = self.checkouts / "missing"
        missing.mkdir()
        self.refused_without_git(missing, "doesn't have a Git repository yet", "NO_GIT")      # PX1h-3b-iv: no .git at all is the H5 offer (test_repo_add_local_only)
        gitfile = self.checkouts / "gitfile"
        gitfile.mkdir()
        (gitfile / ".git").write_text(f"gitdir: {self.one / '.git'}\n")
        self.refused_without_git(gitfile, "is a file")
        linked = self.checkouts / "linked"
        linked.mkdir()
        (linked / ".git").symlink_to(self.one / ".git")
        self.refused_without_git(linked, "symbolic link")

    def test_a_worktree_made_by_git_is_refused(self) -> None:
        env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
        tree = self.checkouts / "tree"
        subprocess.run(["git", "-C", str(self.one), "worktree", "add", "-q", str(tree), "-b", "side"], check=True, capture_output=True, env=env)
        self.refused_without_git(tree, "is a file")

    def test_commondir_and_alternates(self) -> None:
        (self.one / ".git" / "commondir").write_text("../elsewhere\n")
        self.refused_without_git(self.one, "commondir")
        (self.one / ".git" / "commondir").unlink()
        info = self.one / ".git" / "objects" / "info"
        info.mkdir(parents=True, exist_ok=True)
        (info / "alternates").write_text("/elsewhere/objects\n")
        self.refused_without_git(self.one, "alternates")
        (info / "alternates").unlink()
        (self.one / ".git" / "config.worktree").write_text("[core]\n\tfsmonitor = /bin/true\n")
        self.refused_without_git(self.one, "config.worktree")
        (self.one / ".git" / "config.worktree").unlink()
        self.assertEqual("example/alpha", self.plan()["repository_id"])

    def test_settings_that_point_git_elsewhere_are_refused(self) -> None:
        config = self.one / ".git" / "config"
        clean = config.read_bytes()
        for text, words in (("[core]\n\tworktree = /elsewhere\n", "core.worktree"), ("[extensions]\n\tworktreeConfig = true\n", "extensions.worktreeconfig")):
            config.write_bytes(clean)
            self.append_config(text)
            self.refused_without_git(self.one, words)
        config.write_bytes(clean)

    def test_config_is_a_regular_small_file(self) -> None:
        config = self.one / ".git" / "config"
        self.append_config("# " + "x" * (1024 * 1024) + "\n")
        self.refused_without_git(self.one, "larger than 1024 KiB")
        config.unlink()
        config.symlink_to(self.checkouts / "alpha" / ".git" / "HEAD")
        self.refused_without_git(self.one, "could not be opened as a plain file")
        config.unlink()
        self.refused_without_git(self.one, "could not be opened as a plain file")

    def test_each_hostile_setting_is_refused_before_git_runs(self) -> None:
        original = (self.one / ".git" / "config").read_bytes()
        for name, text in BAD_CONFIGS.items():
            with self.subTest(name):
                (self.one / ".git" / "config").write_bytes(original)
                self.append_config("\n" + text)
                self.refused_without_git(self.one, "config")

    def test_the_words_name_the_setting(self) -> None:
        self.append_config('[merge "x"]\n\tDriver = run\n')
        self.refused_without_git(self.one, "merge.x.driver")

    def test_other_callers_of_discover_repository_are_unchanged(self) -> None:
        self.append_config("[core]\n\tfsmonitor = run\n")
        from forgecommand.repositories import discover_repository
        self.assertEqual("main", discover_repository(self.one)["default_branch"])


class RemoteSchemes(World):
    BAD = {"file url": "file:///tmp/{name}.git", "a bare local path": "/tmp/{name}.git", "a relative path": "../{name}.git", "ext transport": "ext::sh -c id",
           "ext without spaces": "ext::sh@host:x", "git protocol": "git://gitlab.example.test/example/{name}.git", "plain http": "http://gitlab.example.test/example/{name}.git",
           "ftp": "ftp://gitlab.example.test/example/{name}.git", "https without a host": "https:///example/{name}.git", "ssh option as host": "ssh://-oProxyCommand=run/x.git",
           "scp with a bracketed host": "git@[::1]:example/{name}.git", "scp with no path": "git@gitlab.example.test:"}
    GOOD = {"https": "https://gitlab.example.test/example/{name}.git", "ssh": "ssh://git@gitlab.example.test/example/{name}.git", "scp-like": "git@gitlab.example.test:example/{name}.git"}

    def test_bad_schemes_are_refused_and_provider_does_not_bypass(self) -> None:
        for number, (name, remote) in enumerate(self.BAD.items()):
            with self.subTest(name):
                checkout = make_checkout(self.checkouts, f"bad{number}", remote)
                for extra in ((), ("--provider", "gitlab"), ("--provider", "github")):
                    status, body = self.run_cli("repo", "add", str(checkout), "--plan", "--visibility", "private", *extra)
                    self.assertEqual(1, status, body)
                    self.assertIn("REMOTE_SCHEME", json.dumps(body))
                    status, body = self.run_cli("repo", "add", str(checkout), "--confirm", "0" * 64, "--visibility", "private", *extra)
                    self.assertIn("REMOTE_SCHEME", json.dumps(body))
                self.assertFalse(self.registry.exists())

    def test_a_password_or_sign_in_part_is_refused_and_the_secret_appears_nowhere(self) -> None:
        secret = "s3cretvalue"
        for number, remote in enumerate(("https://user:{s}@gitlab.example.test/example/{name}.git", "https://{s}@gitlab.example.test/example/{name}.git",
                                         "ssh://git:{s}@gitlab.example.test/example/{name}.git", "https://user:pa/{s}@gitlab.example.test/example/{name}.git")):
            checkout = make_checkout(self.checkouts, f"cred{number}", remote.replace("{s}", secret))
            with self.subTest(remote):
                for words in (("--plan",), ("--confirm", "0" * 64), ("--plan", "--provider", "gitlab")):
                    status, body = self.run_cli("repo", "add", str(checkout), "--visibility", "private", *words)
                    self.assertEqual(1, status, body)
                    self.assertIn("REMOTE_SCHEME", json.dumps(body))
                    self.assertIn("***@", json.dumps(body))
                    self.assertNotIn(secret, json.dumps(body))
                self.assertFalse(self.registry.exists())
        self.assertFalse((self.root / "runtime" / "repo-add").exists())

    def test_a_login_name_on_ssh_without_a_password_is_accepted(self) -> None:
        checkout = make_checkout(self.checkouts, "loginok", "ssh://git@gitlab.example.test/example/loginok.git")
        self.assertEqual("example/loginok", self.plan(checkout)["repository_id"])

    def test_the_accepted_forms(self) -> None:
        for name, remote in self.GOOD.items():
            with self.subTest(name):
                checkout = make_checkout(self.checkouts, "g" + name.replace("-", ""), remote)
                self.assertEqual(4, self.run_cli("repo", "add", str(checkout), "--plan", "--visibility", "private")[0])


class ConfigReader(unittest.TestCase):
    """The small Git-config reader: the names it returns and what it refuses to guess about."""

    def keys(self, text: str) -> list[str]:
        from forgecommand import checkout_layout
        return checkout_layout.parse_config_keys(text)

    def test_quoted_and_legacy_subsections_and_case(self) -> None:
        self.assertEqual(["remote.my origin.url"], self.keys('[remote "My Origin"]\n\tURL = x\n'))
        self.assertEqual(["remote.a\"b.url"], self.keys('[remote "a\\"b"]\n\turl = x\n'))
        self.assertEqual(["merge.foo.driver"], self.keys("[Merge.Foo]\n\tDRIVER = x\n"))
        self.assertEqual(["core.fsmonitor"], self.keys("[CoRe]\n\tFsMoNiToR = true"))
        self.assertEqual(["a.b", "a.c", "a.d"], self.keys("[a] b = 1\n c\n\td=2 ; comment\n"))

    def test_continuation_comments_and_quotes(self) -> None:
        self.assertEqual(["x.v", "x.two"], self.keys("[x]\n\tv = one \\\n[include]\n\ttwo\n"))      # "[include]" is part of v's value, so it is not a header
        self.assertEqual(["x.v", "x.w"], self.keys('[x]\n\tv = "a ; b" # c\n\tw = a\\\nb\n'))
        self.assertEqual(["include.path"], self.keys("[x]\n# a comment ending in a backslash \\\n[include]\n\tpath = y\n"))   # a comment does not continue
        self.assertEqual(["a.b"], self.keys("[a]\r\n\tb = c\r\n"))
        self.assertEqual([], self.keys(""))

    def test_what_it_cannot_parse_it_refuses(self) -> None:
        from forgecommand import checkout_layout
        for text in ("nonsense\n", "[a\n", '[a "b]\n', "[a b]\n", "[]\n", "[a]\n\tb c\n", '[a]\n\tb = "c\n', "[a]\n\tb = \\x\n", "x = 1\n", "[a]\n\t1b = c\n", "[a]\n\tb = c\0\n"):
            with self.subTest(text), self.assertRaises(checkout_layout.ConfigSyntax):
                self.keys(text)

    def test_refused_key_rules(self) -> None:
        from forgecommand import checkout_layout
        for key in ("include.path", "includeif.gitdir:/x/.path", "filter.x.clean", "credential.https://a.helper", "uploadpack.x", "receive.y", "merge.x.driver", "diff.x.textconv", "diff.x.command", "diff.external",
                    "core.sshcommand", "core.gitproxy", "core.fsmonitor", "core.hookspath", "core.askpass", "core.editor", "core.pager", "sequence.editor", "remote.o.uploadpack",
                    "remote.o.receivepack", "gpg.program", "gpg.ssh.program", "core.alternaterefscommand", "tool.x.cmd", "whatever.sshcommand"):
            with self.subTest(key):
                self.assertIsNotNone(checkout_layout.refused_key(key))
        for key in ("core.bare", "remote.origin.url", "remote.origin.fetch", "branch.main.remote", "user.name", "core.filemode", "gc.auto"):
            with self.subTest(key):
                self.assertIsNone(checkout_layout.refused_key(key))


class SwapBetweenPlanAndConfirm(World):
    """S7: the checkout's identity, ``.git``, its settings and the policies are bound into the digest."""

    def assert_stale(self, digest: str) -> None:
        before = self.registry.read_bytes() if self.registry.exists() else None
        status, body = self.confirm(digest)
        self.assertEqual(1, status, body)
        self.assertIn("PLAN_STALE", json.dumps(body))
        self.assertEqual(before, self.registry.read_bytes() if self.registry.exists() else None)

    def test_the_plan_names_what_it_bound(self) -> None:
        binding = self.plan()["checkout_binding"]
        self.assertEqual(self.one.lstat().st_ino, binding["checkout_dev_ino"][1])
        self.assertEqual((self.one / ".git").lstat().st_ino, binding["git_dir_dev_ino"][1])
        self.assertEqual(__import__("hashlib").sha256((self.one / ".git" / "config").read_bytes()).hexdigest(), binding["git_config_sha256"])
        self.assertRegex(binding["policies_sha256"], r"^[0-9a-f]{64}$")

    def test_the_same_state_gives_the_same_digest(self) -> None:
        self.assertEqual(self.plan()["digest"], self.plan()["digest"])

    def test_a_checkout_replaced_by_a_copy_is_stale(self) -> None:
        digest = self.plan()["digest"]
        away = self.checkouts / "alpha-away"
        self.one.rename(away)
        shutil.copytree(away, self.one, symlinks=True)
        self.assertNotEqual(digest, self.plan()["digest"])
        self.assert_stale(digest)

    def test_a_rewritten_config_is_stale(self) -> None:
        digest = self.plan()["digest"]
        with open(self.one / ".git" / "config", "a") as handle:
            handle.write("# harmless\n")
        self.assert_stale(digest)

    def test_a_replaced_dot_git_is_stale(self) -> None:
        digest = self.plan()["digest"]
        shutil.copytree(self.one / ".git", self.checkouts / "dotgit-copy", symlinks=True)
        shutil.rmtree(self.one / ".git")
        (self.checkouts / "dotgit-copy").rename(self.one / ".git")
        self.assert_stale(digest)

    def test_changed_policies_are_stale(self) -> None:
        digest = self.plan()["digest"]
        path = self.root / "config" / "policies.json"
        body = json.loads(path.read_text())
        body["check_catalog"]["checks"]["example/other"] = {"argv": ["python3", "-m", "compileall", "src"]}
        path.write_text(json.dumps(body))
        self.assert_stale(digest)

    def test_an_untouched_checkout_still_confirms(self) -> None:
        digest = self.plan()["digest"]
        status, body = self.confirm(digest)
        self.assertEqual(0, status, body)

if __name__ == "__main__":
    unittest.main()
