"""Stage 17b.3a (D-028, D-041): the workstation commands ``forgecommand policy set|import|export|history``, ``forgecommand limits ...`` and ``forgecommand groups ...``.

They run the same service layer as the Admin page, so a command and a page button cannot disagree.  Each change shows what changes and every rule it weakens, and asks y/N (``--yes``
in a script).  The workstation may make the changes the page may not.  Output is plain English with runnable examples; the JSON is the log.
"""
from __future__ import annotations

import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from forgecommand import cli
from forgecommand import operator_commands as oc
from forgecommand.policy_store import CAPACITY, POLICIES, RETRY, PolicyStore
from tests import fast_fixtures
from tests.intent_world import IntentWorld, REPOSITORY

SECOND = "acme/second"
GROUP = "example-group"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class PolicyCliWorld(IntentWorld):
    EXTRA_REPOSITORIES = (SECOND,)
    CLOUD_ALLOWED = False

    def cli(self, *args: str, answers: list[str] | None = None, terminal: bool = False, json_output: bool = True) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        asked: list[str] = []

        def ask(question: str) -> str:
            asked.append(question)
            return (answers or [""]).pop(0)
        prefix = ["--root", str(self.root), *(["--json"] if json_output else [])]
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json" if json_output else "plain"}), patch("forgecommand.qualification_run._default_ask", ask), \
                patch("forgecommand.qualification_run.interactive_terminal", lambda: terminal), redirect_stdout(out), redirect_stderr(err):
            code = cli.main([*prefix, *args])
        self.asked = asked
        return code, out.getvalue(), err.getvalue()

    def done(self, *args: str) -> dict:
        code, out, err = self.cli(*args, "--yes")
        self.assertEqual(0, code, out + err)
        return json.loads(out)

    def refused(self, *args: str) -> str:
        code, out, err = self.cli(*args, "--yes")
        self.assertEqual(1, code, out + err)
        return json.loads(out)["error"]["message"]

    def store(self) -> PolicyStore:
        return PolicyStore(self.db)


class PolicySetTests(PolicyCliWorld):
    def test_a_flag_change_shows_every_weakened_rule_asks_and_records_a_version(self) -> None:
        code, out, err = self.cli("policy", "set", "flag", "orchestrator_core", "restricted_parallelism", "false", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertIn("Profile orchestrator_core: restricted_parallelism on → off", err)
        self.assertIn("This weakens a rule in profile orchestrator_core: the requirement restricted_parallelism is turned off", err)
        self.assertIn(f"repository {REPOSITORY}", err)
        self.assertEqual(["Make this change? [y/N]"], self.asked)
        result = json.loads(out)
        self.assertEqual(("CHANGED", {"policies": 2}), (result["status"], result["versions"]))
        self.assertFalse(self.controller.policy_body["profiles"]["orchestrator_core"]["restricted_parallelism"])
        self.assertEqual(("workstation", "local:uid:%d" % os.getuid()), (self.store().current(POLICIES).source, self.store().current(POLICIES).changed_by))

    def test_declining_changes_nothing(self) -> None:
        code, out, err = self.cli("policy", "set", "flag", "orchestrator_core", "restricted_parallelism", "false", answers=["n"], terminal=True)
        self.assertEqual((0, "DECLINED"), (code, json.loads(out)["status"]))
        self.assertEqual(1, self.store().head(POLICIES))

    def test_a_script_needs_yes_and_a_terminal_otherwise(self) -> None:
        code, out, err = self.cli("policy", "set", "flag", "orchestrator_core", "restricted_parallelism", "false")
        self.assertEqual(1, code)
        self.assertIn("Add --yes to confirm when not run in a terminal", json.loads(out)["error"]["message"])
        self.assertEqual(1, self.store().head(POLICIES))

    def test_the_workstation_makes_the_changes_the_page_may_not(self) -> None:
        done = self.done("policy", "set", "flag", "personal_private", "workers_can_push", "true")
        self.assertTrue(done["workstation_only"])
        self.assertTrue(self.controller.policy_body["profiles"]["personal_private"]["workers_can_push"])
        done = self.done("policy", "set", "flag", "orchestrator_core", "human_approval_high", "false")
        self.assertTrue(done["workstation_only"])
        self.done("policy", "set", "repo-profile", REPOSITORY, "internal_reviewed")
        self.assertEqual("internal_reviewed", self.db.query("SELECT policy_profile FROM repositories WHERE repository_id=?", (REPOSITORY,))[0][0])

    def test_allowlist_limit_retry_and_profiles(self) -> None:
        self.done("policy", "set", "create-profile", "--empty", "example-strict-v1", "--layer", "operating")
        self.done("policy", "set", "allowlist", "example-strict-v1", "machine", "local", "elsewhere")
        self.done("policy", "set", "allowlist", "example-strict-v1", "machine", "--add", "third")
        self.done("policy", "set", "allowlist", "example-strict-v1", "machine", "--without", "elsewhere")
        self.assertEqual(["local", "third"], self.controller.policy_body["operating_profiles"]["example-strict-v1"]["allowlists"]["machine"])
        self.done("policy", "set", "limit", "example-strict-v1", "attempt_limit", "2")
        self.done("policy", "set", "limit", "example-strict-v1", "attempt_limit", "--remove")
        self.assertNotIn("limits", self.controller.policy_body["operating_profiles"]["example-strict-v1"])
        self.done("policy", "set", "retry", "TIMEOUT", "--max-retries", "1", "--delays", "30")
        self.assertEqual({"action": "RETRY", "max_retries": 1, "delays_seconds": [30]}, self.controller.retry_policy_body["rules"]["TIMEOUT"])
        self.done("policy", "set", "create-profile", "orchestrator_core", "example-copy-v1", "--operating", "example-strict-v1")
        self.assertEqual("example-strict-v1", self.controller.policy_body["profiles"]["example-copy-v1"]["operating_profile"])
        self.done("policy", "set", "repo-profile", SECOND, "example-copy-v1")
        self.assertIn("is used by", self.refused("policy", "set", "delete-profile", "example-copy-v1"))
        self.done("policy", "set", "repo-profile", SECOND, "orchestrator_core")
        self.done("policy", "set", "delete-profile", "example-copy-v1")
        self.done("policy", "set", "delete-profile", "example-strict-v1", "--layer", "operating")
        self.assertNotIn("example-strict-v1", self.controller.policy_body.get("operating_profiles", {}))

    def test_import_refuses_a_file_that_deletes_a_profile_a_repository_uses(self) -> None:
        self.done("policy", "set", "create-profile", "orchestrator_core", "example-copy-v1")
        self.done("policy", "set", "repo-profile", SECOND, "example-copy-v1")
        target = os.path.join(self.temp.name, "policies-delete.json")
        self.assertEqual(0, self.cli("policy", "export", target)[0])
        document = json.loads(open(target).read())
        del document["profiles"]["example-copy-v1"]
        open(target, "w").write(json.dumps(document))
        before = self.store().heads()
        message = self.refused("policy", "import", target)
        self.assertIn("This file would delete the policy profile example-copy-v1 is used by", message)
        self.assertIn(SECOND, message)
        self.assertEqual(before, self.store().heads())

    def test_a_refused_change_is_in_plain_words_and_changes_nothing(self) -> None:
        self.assertIn("not a flag a policy profile has", self.refused("policy", "set", "flag", "orchestrator_core", "self_deploys", "true"))
        self.assertIn("There is no policy profile called", self.refused("policy", "set", "flag", "nope", "human_approval", "true"))
        self.assertIn("Nothing would change", self.refused("policy", "set", "flag", "orchestrator_core", "human_approval", "true"))
        self.assertIn("Say what to do with the allowlist", self.refused("policy", "set", "allowlist", "x", "machine"))
        self.assertIn("Give the new value", self.refused("policy", "set", "limit", "x", "turn_limit"))
        self.assertEqual({POLICIES: 1, RETRY: 1, CAPACITY: 1}, self.store().heads())

    def test_group_assignment(self) -> None:
        self.done("groups", "create", GROUP, "--label", "Example group")
        self.done("groups", "add", GROUP, REPOSITORY, SECOND)
        done = self.done("policy", "set", "repo-profile", "--group", GROUP, "personal_private")
        self.assertEqual(sorted([REPOSITORY, SECOND]), sorted(done["assigned"]))
        self.assertEqual({"via_group": GROUP}, {"via_group": self.db.query("SELECT via_group FROM repository_profile_assignments LIMIT 1")[0][0]})


class PolicyGateSetTests(PolicyCliWorld):
    def gate(self) -> dict | None:
        return self.controller.policy_body["profiles"]["orchestrator_core"].get("assessment_gate")

    def history_lines(self) -> list[str]:
        code, out, err = self.cli("policy", "history", "--limit", "1")
        self.assertEqual(0, code, out + err)
        return json.loads(out)["versions"][0]["changes"]

    def test_turning_the_gate_on_shows_the_line_and_records_a_history_row(self) -> None:
        code, out, err = self.cli("policy", "set", "gate", "orchestrator_core", "--enabled", "true", "--reason", "a test of the gate", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertIn("Profile orchestrator_core: assessment gate off, blocks at high → on, blocks at high", err)
        self.assertNotIn("This weakens a rule", err)
        self.assertEqual(["Make this change? [y/N]"], self.asked)
        self.assertEqual(("CHANGED", {"policies": 2}), (json.loads(out)["status"], json.loads(out)["versions"]))
        self.assertEqual({"enabled": True, "block_at_severity": "high"}, self.gate())
        self.assertEqual(["Profile orchestrator_core: assessment gate off, blocks at high → on, blocks at high."], self.history_lines())

    def test_only_the_severity_changes_and_the_enabled_field_is_kept(self) -> None:
        self.done("policy", "set", "gate", "orchestrator_core", "--enabled", "true")
        self.done("policy", "set", "gate", "orchestrator_core", "--severity", "MEDIUM")
        self.assertEqual({"enabled": True, "block_at_severity": "medium"}, self.gate())
        self.assertEqual(["Profile orchestrator_core: assessment gate on, blocks at high → on, blocks at medium."], self.history_lines())
        self.done("policy", "set", "gate", "orchestrator_core", "--enabled", "false")
        self.assertEqual({"enabled": False, "block_at_severity": "medium"}, self.gate())

    def test_a_refused_gate_change_is_in_plain_words_and_changes_nothing(self) -> None:
        self.assertIn("There is no policy profile called", self.refused("policy", "set", "gate", "nope", "--enabled", "true"))
        self.assertIn("one of: critical, high, medium, low, info, other", self.refused("policy", "set", "gate", "orchestrator_core", "--severity", "severe"))
        self.assertIn("Say what to change in the gate", self.refused("policy", "set", "gate", "orchestrator_core"))
        self.assertIn("Nothing would change", self.refused("policy", "set", "gate", "orchestrator_core", "--enabled", "false"))
        self.assertIn("Nothing would change", self.refused("policy", "set", "gate", "orchestrator_core", "--severity", "high"))
        self.done("policy", "set", "gate", "orchestrator_core", "--enabled", "true", "--severity", "low")
        self.assertIn("Nothing would change", self.refused("policy", "set", "gate", "orchestrator_core", "--enabled", "true", "--severity", "LOW"))
        self.assertEqual({POLICIES: 2, RETRY: 1, CAPACITY: 1}, self.store().heads())

    def test_turning_the_gate_off_or_raising_the_severity_is_listed_as_weakened(self) -> None:
        self.done("policy", "set", "gate", "orchestrator_core", "--enabled", "true", "--severity", "high")
        code, out, err = self.cli("policy", "set", "gate", "orchestrator_core", "--severity", "critical", answers=["n"], terminal=True)
        self.assertEqual((0, "DECLINED"), (code, json.loads(out)["status"]))
        self.assertIn("This weakens a rule in profile orchestrator_core: the assessment gate blocks at critical instead of high", err)
        code, out, err = self.cli("policy", "set", "gate", "orchestrator_core", "--enabled", "false", answers=["n"], terminal=True)
        self.assertIn("This weakens a rule in profile orchestrator_core: the assessment gate (blocking at high) is turned off", err)
        self.assertEqual({"enabled": True, "block_at_severity": "high"}, self.gate())
        self.assertEqual(2, self.store().head(POLICIES))

    def test_a_stricter_gate_is_not_weakened(self) -> None:
        self.done("policy", "set", "gate", "orchestrator_core", "--enabled", "true", "--severity", "critical")
        code, out, err = self.cli("policy", "set", "gate", "orchestrator_core", "--severity", "low", answers=["n"], terminal=True)
        self.assertIn("assessment gate on, blocks at critical → on, blocks at low", err)
        self.assertNotIn("This weakens a rule", err)

    def test_a_declined_answer_changes_nothing(self) -> None:
        code, out, err = self.cli("policy", "set", "gate", "orchestrator_core", "--enabled", "true", answers=["n"], terminal=True)
        self.assertEqual((0, "DECLINED"), (code, json.loads(out)["status"]))
        self.assertIsNone(self.gate())
        self.assertEqual(1, self.store().head(POLICIES))


class PolicyImportExportTests(PolicyCliWorld):
    def test_export_writes_a_file_import_reads_and_an_unchanged_file_changes_nothing(self) -> None:
        target = os.path.join(self.temp.name, "policies-out.json")
        code, out, err = self.cli("policy", "export", target)
        self.assertEqual(0, code, out + err)
        self.assertEqual(self.controller.policy_body, json.loads(open(target).read()))
        self.assertEqual(0o600, os.stat(target).st_mode & 0o777)
        code, out, err = self.cli("policy", "export", target)
        self.assertEqual(1, code)
        self.assertIn("already exists", json.loads(out)["error"]["message"])
        self.assertIn("holds what the controller already has", self.refused("policy", "import", target))
        relabelled = json.loads(open(target).read())
        relabelled["version"] = "a-different-label"
        other = os.path.join(self.temp.name, "relabelled.json")
        with open(other, "w") as handle:
            json.dump(relabelled, handle)
        self.assertIn("holds what the controller already has", self.refused("policy", "import", other), "only the label differs, and the label is the controller's to stamp")
        self.assertEqual(1, self.store().head(POLICIES))

    def test_import_shows_the_differences_and_every_weakened_rule_and_is_the_only_way_to_change_the_checks(self) -> None:
        document = json.loads(json.dumps(self.controller.policy_body))
        document["profiles"]["orchestrator_core"]["restricted_parallelism"] = False
        document["check_catalog"]["checks"][f"{REPOSITORY}/new"] = {"argv": ["/usr/bin/true"], "repository": REPOSITORY}
        target = os.path.join(self.temp.name, "edited.json")
        with open(target, "w") as handle:
            json.dump(document, handle)
        code, out, err = self.cli("policy", "import", target, answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertIn("Profile orchestrator_core: restricted_parallelism on → off.", err)
        self.assertIn("This weakens a rule", err)
        self.assertIn(f"The check catalog changed (added: {REPOSITORY}/new)", err)
        self.assertIn("This import is workstation-only (the commands the controller runs as checks (the check catalog) change)", err)
        self.assertNotIn("/usr/bin/true", err)
        self.assertIn(f"{REPOSITORY}/new", self.controller.policy_body["check_catalog"]["checks"])
        self.assertEqual("import", self.store().current(POLICIES).source)

    def test_an_invalid_file_is_refused_and_never_stored(self) -> None:
        target = os.path.join(self.temp.name, "bad.json")
        with open(target, "w") as handle:
            json.dump({**self.controller.policy_body, "profiles": {"bad": {"workers_can_push": "yes"}}}, handle)
        message = self.refused("policy", "import", target)
        self.assertIn("would not be valid", message)
        self.assertIn("never stored", message)
        notes = os.path.join(self.temp.name, "notes.txt")
        with open(notes, "w") as handle:
            handle.write("not json")
        self.assertIn("is not valid JSON", self.refused("policy", "import", notes))
        self.assertEqual(1, self.store().head(POLICIES))

    def test_the_retry_and_capacity_files_are_imported_by_their_shape(self) -> None:
        retry = json.loads(json.dumps(self.controller.retry_policy_body))
        retry["rules"]["TIMEOUT"]["max_retries"] = 1
        retry_file = os.path.join(self.temp.name, "retry.json")
        with open(retry_file, "w") as handle:
            json.dump(retry, handle)
        self.assertEqual("retry", self.done("policy", "import", retry_file)["document"])
        capacity = {"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "from-a-file", "pools": []}
        capacity_file = os.path.join(self.temp.name, "capacity.json")
        with open(capacity_file, "w") as handle:
            json.dump(capacity, handle)
        self.assertEqual("capacity", self.done("policy", "import", capacity_file)["document"])
        self.assertEqual("from-a-file", self.store().current(CAPACITY).document["policy_id"])

    def test_history_says_who_when_why_and_what(self) -> None:
        self.done("policy", "set", "flag", "orchestrator_core", "restricted_parallelism", "false", "--reason", "a test of the history")
        code, out, err = self.cli("policy", "history")
        self.assertEqual(0, code, out + err)
        history = json.loads(out)
        self.assertEqual([2, 1], [item["version"] for item in history["versions"]])
        self.assertEqual(("workstation", "a test of the history"), (history["versions"][0]["source"], history["versions"][0]["reason"]))
        self.assertEqual(["Profile orchestrator_core: restricted_parallelism on → off."], history["versions"][0]["changes"])
        code, out, err = self.cli("policy", "history", "--document", "retry", "--limit", "1")
        self.assertEqual(1, len(json.loads(out)["versions"]))


class LimitsCliTests(PolicyCliWorld):
    def test_pools_are_set_changed_listed_and_removed(self) -> None:
        self.done("groups", "create", GROUP, "--label", "Example group")
        self.done("groups", "add", GROUP, REPOSITORY)
        self.done("limits", "set-pool", "example-pool", "2", "--group", GROUP)
        self.done("limits", "set-pool", "everything", "5", "--all")
        self.done("limits", "set-pool", "one-repo", "1", "--repository", SECOND)
        self.done("limits", "set-pool", "example-pool", "3")
        pools = {pool["pool_id"]: pool for pool in self.store().current(CAPACITY).document["pools"]}
        self.assertEqual({"group": [GROUP]}, pools["example-pool"]["selector"])
        self.assertEqual((3, {"global": ["all"]}, {"repository": [SECOND]}), (pools["example-pool"]["limit"], pools["everything"]["selector"], pools["one-repo"]["selector"]))
        code, out, err = self.cli("limits", "show")
        shown = json.loads(out)
        self.assertEqual(0, code, out + err)
        self.assertEqual((True, 2), (shown["read_only"], shown["worker_limit"]))
        self.assertIn("forgecommand setup setting worker_limit --set", shown["how_to_change"]["worker_limit"])
        self.assertEqual(3, len(shown["pools"]))
        self.assertIn("group example-group", " ".join(pool["words"] for pool in shown["pools"] if pool["pool_id"] == "example-pool"))
        self.done("limits", "remove-pool", "example-pool")
        self.assertEqual(["everything", "one-repo"], sorted(pool["pool_id"] for pool in self.store().current(CAPACITY).document["pools"]))
        self.assertIn("There is no pool called", self.refused("limits", "remove-pool", "example-pool"))
        self.assertIn("There is no group called", self.refused("limits", "set-pool", "bad", "1", "--group", "example-nothing"))

    def test_the_pool_list_says_one_slot_for_a_limit_of_one(self) -> None:
        self.done("limits", "set-pool", "one-repo", "1", "--repository", SECOND)
        self.done("limits", "set-pool", "everything", "2", "--all")
        code, out, err = self.cli("limits", "show", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("one-repo: at most 1 slot for", out)
        self.assertNotIn("1 slots", out)
        self.assertIn("everything: at most 2 slots for", out)
        self.assertIn("is not a registered repository", self.refused("limits", "set-pool", "bad", "1", "--repository", "nobody/nothing"))


class GuidedOptionTests(PolicyCliWorld):
    """P8-04a1: the guided commands for profile options, operating-profile options, the operating retry overlay and a pool's on_unknown."""

    def operating(self) -> dict:
        return self.controller.policy_body["operating_profiles"]["example-strict-v1"]

    def test_profile_option_sets_the_minimum_qualification_and_lowering_it_is_listed_weakened(self) -> None:
        self.done("policy", "set", "profile-option", "orchestrator_core", "--min-qualification-kind", "EXTENDED")
        self.assertEqual("EXTENDED", self.controller.policy_body["profiles"]["orchestrator_core"]["min_qualification_kind"])
        code, out, err = self.cli("policy", "set", "profile-option", "orchestrator_core", "--min-qualification-kind", "QUICK", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertIn("minimum qualification EXTENDED → QUICK", err)
        self.assertIn("This weakens a rule in profile orchestrator_core: the minimum qualification changes from EXTENDED to QUICK", err)
        self.assertEqual(["Make this change? [y/N]"], self.asked)
        self.assertEqual("QUICK", self.controller.policy_body["profiles"]["orchestrator_core"]["min_qualification_kind"])

    def test_declining_a_profile_option_changes_nothing(self) -> None:
        code, out, _err = self.cli("policy", "set", "profile-option", "orchestrator_core", "--min-qualification-kind", "STANDARD", answers=["n"], terminal=True)
        self.assertEqual((0, "DECLINED"), (code, json.loads(out)["status"]))
        self.assertEqual(1, self.store().head(POLICIES))

    def test_profile_option_attaches_and_detaches_an_operating_profile_and_detaching_is_weakened(self) -> None:
        self.done("policy", "set", "create-profile", "--empty", "example-strict-v1", "--layer", "operating")
        self.done("policy", "set", "profile-option", "orchestrator_core", "--operating", "example-strict-v1")
        self.assertEqual("example-strict-v1", self.controller.policy_body["profiles"]["orchestrator_core"]["operating_profile"])
        code, out, err = self.cli("policy", "set", "profile-option", "orchestrator_core", "--no-operating", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertTrue(any("is detached" in line for line in json.loads(out)["weakened"]))
        self.assertNotIn("operating_profile", self.controller.policy_body["profiles"]["orchestrator_core"])

    def test_detaching_a_push_withholding_overlay_is_applied_at_the_workstation(self) -> None:
        """P8-04a1 repair (S1): the same change an admin session is refused is applied by the workstation command with --yes."""
        self.done("policy", "set", "create-profile", "--empty", "example-strict-v1", "--layer", "operating")
        self.done("policy", "set", "flag", "example-strict-v1", "controller_can_push", "false", "--layer", "operating")
        self.done("policy", "set", "profile-option", "orchestrator_core", "--operating", "example-strict-v1")
        self.done("policy", "set", "profile-option", "orchestrator_core", "--no-operating")
        self.assertNotIn("operating_profile", self.controller.policy_body["profiles"]["orchestrator_core"])

    def test_profile_option_refusals_are_plain_and_change_nothing(self) -> None:
        self.assertIn("There is no operating profile called", self.refused("policy", "set", "profile-option", "orchestrator_core", "--operating", "example-missing-v1"))
        self.assertIn("There is no policy profile called", self.refused("policy", "set", "profile-option", "nope", "--min-qualification-kind", "QUICK"))
        self.assertIn("Say exactly one option", self.refused("policy", "set", "profile-option", "orchestrator_core"))
        self.assertIn("Say exactly one option", self.refused("policy", "set", "profile-option", "orchestrator_core", "--no-operating", "--min-qualification-kind", "QUICK"))
        self.assertEqual({POLICIES: 1, RETRY: 1, CAPACITY: 1}, self.store().heads())

    def test_operating_option_sets_lowers_and_clears_the_minimums(self) -> None:
        self.done("policy", "set", "create-profile", "--empty", "example-strict-v1", "--layer", "operating")
        done = self.done("policy", "set", "operating-option", "example-strict-v1", "--minimum-review", "CROSS_MODEL", "--verification-depth", "FULL", "--min-qualification-kind", "STANDARD")
        self.assertEqual([], done["weakened"])
        self.assertEqual(({"minimum_mode": "CROSS_MODEL"}, {"minimum_depth": "FULL"}, "STANDARD"),
                         (self.operating()["review"], self.operating()["verification"], self.operating()["min_qualification_kind"]))
        done = self.done("policy", "set", "operating-option", "example-strict-v1", "--minimum-review", "DETERMINISTIC_ONLY", "--verification-depth", "STANDARD")
        self.assertEqual(2, len(done["weakened"]))
        done = self.done("policy", "set", "operating-option", "example-strict-v1", "--clear-minimum-review", "--clear-verification-depth", "--clear-min-qualification-kind")
        self.assertTrue(any("minimum qualification changes from STANDARD to none" in line for line in done["weakened"]))
        for key in ("review", "verification", "min_qualification_kind"):
            self.assertNotIn(key, self.operating())

    def test_operating_option_refusals(self) -> None:
        self.assertIn("There is no operating profile called", self.refused("policy", "set", "operating-option", "example-missing-v1", "--minimum-review", "CROSS_MODEL"))
        self.assertIn("Say what to change", self.refused("policy", "set", "operating-option", "example-strict-v1"))
        self.assertIn("not both", self.refused("policy", "set", "operating-option", "example-strict-v1", "--minimum-review", "CROSS_MODEL", "--clear-minimum-review"))

    def test_the_operating_retry_overlay_is_set_lowered_and_removed(self) -> None:
        self.done("policy", "set", "create-profile", "--empty", "example-strict-v1", "--layer", "operating")
        done = self.done("policy", "set", "retry", "TIMEOUT", "--operating", "example-strict-v1", "--max-retries", "1", "--action", "FAIL")
        self.assertEqual({"max_retries": 1, "action": "FAIL"}, self.operating()["retry"]["TIMEOUT"])
        self.assertEqual({POLICIES: 3, RETRY: 1, CAPACITY: 1}, self.store().heads())          # the shared retry rules are untouched
        self.assertEqual([], done["weakened"])
        done = self.done("policy", "set", "retry", "TIMEOUT", "--operating", "example-strict-v1", "--max-retries", "3")
        self.assertTrue(any("retries for TIMEOUT are raised from 1 to 3" in line for line in done["weakened"]))
        done = self.done("policy", "set", "retry", "TIMEOUT", "--operating", "example-strict-v1", "--remove")
        self.assertTrue(any("retry rule for TIMEOUT is removed" in line for line in done["weakened"]))
        self.assertNotIn("retry", self.operating())
        self.assertIn("nothing to remove", self.refused("policy", "set", "retry", "TIMEOUT", "--operating", "example-strict-v1", "--remove"))

    def test_the_operating_retry_overlay_refusals(self) -> None:
        self.assertIn("--remove takes the operating profile", self.refused("policy", "set", "retry", "TIMEOUT", "--remove"))
        self.assertIn("not delays", self.refused("policy", "set", "retry", "TIMEOUT", "--operating", "example-strict-v1", "--delays", "30"))
        self.assertIn("There is no operating profile called", self.refused("policy", "set", "retry", "TIMEOUT", "--operating", "example-missing-v1", "--max-retries", "1"))

    def test_on_unknown_is_set_on_a_pool_and_match_is_listed_weakened(self) -> None:
        done = self.done("limits", "set-pool", "example-pool", "2", "--all", "--on-unknown", "refuse")
        self.assertEqual("refuse", self.store().current(CAPACITY).document["pools"][0]["on_unknown"])
        self.assertEqual([], done["weakened"])
        code, out, err = self.cli("limits", "set-pool", "example-pool", "2", "--on-unknown", "match", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertIn("This weakens a rule in the capacity pools: the capacity pool example-pool changed what it limits (on_unknown)", err)
        self.assertEqual("match", self.store().current(CAPACITY).document["pools"][0]["on_unknown"])
        self.done("limits", "set-pool", "example-pool", "2", "--on-unknown", "refuse")          # (the existing pool_changed rule lists every change of terms, in either direction)
        self.assertEqual("refuse", self.store().current(CAPACITY).document["pools"][0]["on_unknown"])
        self.assertIn("Nothing would change", self.refused("limits", "set-pool", "example-pool", "2", "--on-unknown", "refuse"))

    def test_a_new_pool_keeps_refuse_by_default(self) -> None:
        self.done("limits", "set-pool", "example-pool", "2", "--all")
        self.assertEqual("refuse", self.store().current(CAPACITY).document["pools"][0]["on_unknown"])


class GroupsCliTests(PolicyCliWorld):
    def test_create_add_share_cloud_and_delete(self) -> None:
        self.done("groups", "create", GROUP, "--label", "Example group")
        self.done("groups", "add", GROUP, REPOSITORY, SECOND)
        self.done("groups", "rename", GROUP, "--label", "Example set")
        self.accounts = self.service.accounts
        self.accounts.create("Dana", "operator", actor="test")
        shared = self.done("groups", "share", GROUP, "--to", "Dana", "--level", "edit")
        self.assertEqual(sorted([REPOSITORY, SECOND]), sorted(shared["changed"]))
        self.done("groups", "cloud", GROUP, "grant")
        self.assertEqual({REPOSITORY, SECOND}, self.service.admin.cloud.granted_ids())
        code, out, err = self.cli("groups", "show", GROUP)
        shown = json.loads(out)
        self.assertEqual(("Example set", sorted([REPOSITORY, SECOND]), 2), (shown["label"], shown["members"], len(shown["actions"])))
        code, out, err = self.cli("groups", "list")
        self.assertEqual([GROUP], [item["group_id"] for item in json.loads(out)["groups"]])
        self.done("groups", "unshare", GROUP, "--to", "Dana")
        self.done("groups", "cloud", GROUP, "revoke")
        self.done("groups", "remove", GROUP, SECOND)
        self.done("groups", "delete", GROUP)
        self.assertEqual([], json.loads(self.cli("groups", "list")[1])["groups"])
        self.assertIn("There is no group called", self.refused("groups", "delete", GROUP))

    def test_a_refused_group_change_is_in_plain_words(self) -> None:
        self.assertIn("not a group id", self.refused("groups", "create", "Bad_Id", "--label", "x"))
        self.done("groups", "create", GROUP, "--label", "Example group")
        self.assertIn("already a group", self.refused("groups", "create", GROUP, "--label", "x"))
        self.assertIn("not registered", self.refused("groups", "add", GROUP, "nobody/nothing"))
        self.assertIn("no members yet", self.refused("groups", "cloud", GROUP, "grant"))


class PlainOutputTests(PolicyCliWorld):
    def test_the_plain_output_is_english_with_runnable_commands(self) -> None:
        code, out, err = self.cli("policy", "set", "flag", "orchestrator_core", "restricted_parallelism", "false", "--yes", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("The policies are now version 2 (they were version 1).", out)
        self.assertIn("Profile orchestrator_core: restricted_parallelism on → off", out)
        self.assertNotIn('"status"', out)
        code, out, err = self.cli("policy", "history", json_output=False)
        self.assertIn("Version 2", out)
        self.assertIn("changed", out)
        code, out, err = self.cli("groups", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("There are no repository groups yet.", out)
        self.assertIn("forgecommand groups create example-group --label 'Example group'", out)
        for line in out.splitlines():
            if "forgecommand " in line and ": " in line:
                self.assertEqual([], oc.placeholder_tokens(line.split(": ", 1)[1]), line)
        code, out, err = self.cli("limits", "show", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Worker limit: 2", out)
        self.assertIn("There are no capacity pools", out)


if __name__ == "__main__":
    unittest.main()
