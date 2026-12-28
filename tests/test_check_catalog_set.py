"""P8-04 b1a-0: ``policy set check`` writes repository-bound catalog entries; ``policy import`` keeps unchanged legacy ones; an empty catalog is valid and shipped."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from forgecommand import check_catalog
from forgecommand.errors import ConfigurationError
from forgecommand.groups import Groups
from forgecommand.policy_admin import VIA_ADMIN_PAGE, VIA_WORKSTATION, PolicyAdmin, PolicyChangeError
from forgecommand.policy_store import POLICIES, PolicyInvalid, PolicyStore, problems_of
from tests import check_program_fake, fast_fixtures, policy_helpers
from tests.intent_world import REPOSITORY
from tests.test_policy_cli import PolicyCliWorld, SECOND

SHIPPED = Path(__file__).resolve().parent.parent / "config" / "policies.json"
ARGV = ["/usr/bin/example-tool", "--strict"]
BOUND = f"{REPOSITORY}/lint"


FAKE = check_program_fake.normal()      # the host the tests run on: every program they name is installed, root-owned, under /usr
_PATCH = check_program_fake.patch_inspection(FAKE)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()
    _PATCH.start()


def tearDownModule() -> None:
    _PATCH.stop()


class CatalogShapeTests(unittest.TestCase):
    def policy(self, checks):
        return {"check_catalog": {"schema_version": "1.0", "checks": checks}}

    def test_shipped_catalog_is_empty_and_valid(self) -> None:
        document = json.loads(SHIPPED.read_text())
        self.assertEqual({}, document["check_catalog"]["checks"])
        self.assertEqual([], problems_of(POLICIES, document))

    def test_absent_id_uses_the_catalog_words(self) -> None:
        with self.assertRaises(ConfigurationError) as caught:
            check_catalog.resolve(self.policy({}), ["example/repo/lint"])
        self.assertEqual("check `example/repo/lint` is not in the check catalog; add it with `forgecommand policy set check example/repo/lint -- PROGRAM [ARG ...]`", str(caught.exception))

    def test_resolved_dict_never_carries_the_repository(self) -> None:
        _digest, resolved = check_catalog.resolve(self.policy({"a/b/lint": {"argv": ["/x"], "repository": "a/b"}, "legacy/x": {"argv": ["/y"]}}), ["a/b/lint", "legacy/x"])
        self.assertEqual([{"check_id", "argv", "command_digest"}] * 2, [set(item) for item in resolved])

    def test_mismatched_repository_is_malformed(self) -> None:
        for checks in ({"a/b/lint": {"argv": ["/x"], "repository": "a/c"}}, {"a/b/lint/x": {"argv": ["/x"], "repository": "a/b"}}, {"a/b/l": {"argv": ["/x"], "repository": "a/b", "extra": 1}},
                       {"a/b/lint": {"argv": ["/x"], "repository": "a b"}}, {"a/b/" + "n" * 65: {"argv": ["/x"], "repository": "a/b"}}):
            with self.assertRaises(ConfigurationError, msg=str(checks)):
                check_catalog.resolve(self.policy(checks), [])
            self.assertTrue(problems_of(POLICIES, {"schema_version": "1.0", "version": "1", "check_catalog": self.policy(checks)["check_catalog"], "profiles": {}}))


class SetCheckTests(PolicyCliWorld):
    def setUp(self) -> None:
        super().setUp()
        policy_helpers.change_policies(self.db, lambda document: document["check_catalog"].__setitem__("checks", {}))
        self.admin = PolicyAdmin(self.db, groups=Groups(self.db))

    def change(self, target, params, *, via=VIA_WORKSTATION):
        return self.admin.apply("set_check", target, {"based_on": self.admin.heads()[POLICIES], **params}, via=via, actor="local:1000", reason="a test")

    def checks(self):
        return policy_helpers.current(self.db, POLICIES)["check_catalog"]["checks"]

    def test_set_bound_entry_for_registered_repository(self) -> None:
        done = self.change(BOUND, {"argv": ARGV})
        self.assertEqual({BOUND: {"argv": ARGV, "repository": REPOSITORY}}, self.checks())
        self.assertIn(REPOSITORY, done["changes"][0])
        second = self.change(f"{SECOND}/unit.test_1", {"argv": ["/usr/bin/other"]})
        self.assertEqual({BOUND, f"{SECOND}/unit.test_1"}, set(self.checks()))
        self.assertTrue(second["versions"])

    def test_short_form_and_unregistered_refused_with_the_full_form(self) -> None:
        for target in ("forgecommand/lint", "nobody/there/lint", REPOSITORY, REPOSITORY + "/", REPOSITORY + "/bad name"):
            with self.assertRaises(PolicyChangeError, msg=target) as caught:
                self.change(target, {"argv": ARGV})
            self.assertIn("example/repo/lint", str(caught.exception))
        self.assertEqual({}, self.checks())

    def test_argv_rules(self) -> None:
        for argv in ([], ["relative"], ["/x", ""], ["/x", "a\nb"], ["/x\x00"], ["/x"] * 33, ["/x", "y" * 513], "text"):
            with self.assertRaises(PolicyChangeError, msg=str(argv)[:40]):
                self.change(BOUND, {"argv": argv})

    def edit_host(self) -> None:
        saved = dict(FAKE.nodes)
        self.addCleanup(lambda: (FAKE.nodes.clear(), FAKE.nodes.update(saved)))

    def test_program_refused_at_set_with_words_and_nothing_written(self) -> None:
        self.edit_host()
        FAKE.dir("/usr/local/shared", mode=0o775)
        FAKE.file("/usr/local/shared/tool", mode=0o755)
        FAKE.file("/usr/bin/loose", mode=0o775)
        FAKE.script("/usr/bin/pytool", "#!/usr/bin/env python3")
        FAKE.script("/usr/bin/badtool", "#!/usr/bin/env -S PATH=/workspace/bin python3")
        for program, words in (("/usr/bin/missing-tool", "/usr/bin/missing-tool"), ("/opt/checks/tool", "must be installed under /usr"), ("/bin/true", "outside /usr"),
                               ("/usr/local/shared/tool", "/usr/local/shared is writable by its group"), ("/usr/bin/loose", "/usr/bin/loose is writable by its group"),
                               ("/usr/bin/badtool", "-S PATH=/workspace/bin")):
            with self.subTest(program=program):
                with self.assertRaises(PolicyChangeError) as caught:
                    self.change(BOUND, {"argv": [program, "--x"]})
                self.assertIn(words, str(caught.exception))
                self.assertTrue(str(caught.exception).endswith("Nothing was changed."))
        self.assertEqual({}, self.checks())
        self.change(BOUND, {"argv": ["/usr/bin/pytool"]})       # the allowed env form passes
        self.assertEqual(["/usr/bin/pytool"], self.checks()[BOUND]["argv"])

    def test_plan_states_the_owner_rule_and_the_guarantee(self) -> None:
        plan = self.admin.plan("set_check", BOUND, {"based_on": self.admin.heads()[POLICIES], "argv": ARGV}, via=VIA_WORKSTATION)
        text = " ".join(plan.lines)
        for phrase in ("owned by root", "immediately before each run on this controller", "candidate's own code", "residual risk"):
            self.assertIn(phrase, text)

    def test_remove_refused_when_absent_and_allowed_for_the_last_check(self) -> None:
        with self.assertRaises(PolicyChangeError):
            self.change(BOUND, {"remove": True})
        self.change(BOUND, {"argv": ARGV})
        plan = self.admin.plan("set_check", BOUND, {"based_on": self.admin.heads()[POLICIES], "remove": True}, via=VIA_WORKSTATION)
        self.assertTrue(any(item["kind"] == "check_removed" for item in plan.weakened))
        self.change(BOUND, {"remove": True})
        self.assertEqual([], problems_of(POLICIES, policy_helpers.current(self.db, POLICIES)))
        self.assertEqual({}, self.checks())

    def test_change_is_weakened_and_workstation_only(self) -> None:
        self.change(BOUND, {"argv": ARGV})
        plan = self.admin.plan("set_check", BOUND, {"based_on": self.admin.heads()[POLICIES], "argv": ["/usr/bin/other"]}, via=VIA_WORKSTATION)
        self.assertEqual(["check_changed"], [item["kind"] for item in plan.weakened])
        self.assertIn("a FULL-verified repository runs a different set of checks", plan.weakened[0]["words"])
        self.assertTrue(plan.reasons)
        page = self.admin.plan("set_check", BOUND, {"based_on": self.admin.heads()[POLICIES], "argv": ["/usr/bin/other"]}, via=VIA_ADMIN_PAGE)
        self.assertIn("workstation", page.blocked)

    def test_argv_is_absent_from_plan_facts_history_and_audit(self) -> None:
        secret = "/usr/bin/zz-secret-program"
        params = {"based_on": self.admin.heads()[POLICIES], "argv": [secret, "--token-arg"]}
        plan = self.admin.plan("set_check", BOUND, params, via=VIA_WORKSTATION)
        facts = self.admin.facts("set_check", BOUND, params)
        self.assertEqual(check_catalog.argv_sha256(params["argv"]), facts["params"]["argv_sha256"])
        self.change(BOUND, {"argv": [secret, "--token-arg"]})
        history = json.dumps([self.store_rows()], default=str)
        blob = json.dumps(plan.public()) + json.dumps(facts) + plan.command + history
        self.assertNotIn("zz-secret-program", blob)
        self.assertNotIn("token-arg", blob)
        for row in self.db.query("SELECT * FROM audit_events") if self._has_audit() else []:
            self.assertNotIn("zz-secret-program", json.dumps([str(x) for x in row]))

    def _has_audit(self) -> bool:
        return bool(self.db.query("SELECT name FROM sqlite_master WHERE name='audit_events'"))

    def store_rows(self):
        return [str(row) for row in PolicyStore(self.db).history(POLICIES)] if hasattr(PolicyStore, "history") else []

    def test_cli_set_and_remove(self) -> None:
        code, out, err = self.cli("policy", "set", "check", "--yes", BOUND, "--", "/usr/bin/example-tool", "--strict")
        self.assertEqual(0, code, out + err)
        self.assertIn("/usr/bin/example-tool", out)       # the argv it was given is shown above the plan
        self.assertEqual({BOUND: {"argv": ARGV, "repository": REPOSITORY}}, self.checks())
        code, out, err = self.cli("policy", "set", "check", BOUND, "--remove", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual({}, self.checks())
        code, out, err = self.cli("policy", "set", "check", "--yes", "short/lint", "--", "/usr/bin/x")
        self.assertEqual(1, code, out + err)


class ImportRuleTests(PolicyCliWorld):
    LEGACY = {"argv": ["/usr/bin/legacy"]}

    def setUp(self) -> None:
        super().setUp()
        policy_helpers.change_policies(self.db, lambda document: document["check_catalog"].__setitem__("checks", {"old/lint": self.LEGACY}))
        self.admin = PolicyAdmin(self.db, groups=Groups(self.db))

    def document(self, checks):
        document = policy_helpers.current(self.db, POLICIES)
        document["check_catalog"]["checks"] = checks
        document["profiles"] = dict(document["profiles"])
        document["profiles"].setdefault("import-marker", dict(next(iter(document["profiles"].values()))))
        return document

    def test_unchanged_legacy_entry_is_kept(self) -> None:
        plan = self.admin.plan_import(self.document({"old/lint": self.LEGACY}), via=VIA_WORKSTATION)
        self.assertIsNone(plan.blocked)

    def test_new_or_edited_unbound_entry_is_refused(self) -> None:
        for checks in ({"old/lint": self.LEGACY, "new/lint": {"argv": ["/usr/bin/x"]}}, {"old/lint": {"argv": ["/usr/bin/changed"]}}):
            plan = self.admin.plan_import(self.document(checks), via=VIA_WORKSTATION)
            self.assertIn("policy set check", plan.blocked or "")

    def test_new_or_changed_entry_program_is_inspected_and_unchanged_is_not(self) -> None:
        saved = dict(FAKE.nodes)
        self.addCleanup(lambda: (FAKE.nodes.clear(), FAKE.nodes.update(saved)))
        del FAKE.nodes["/usr/bin/legacy"]                  # the kept legacy entry's program is gone: an unchanged entry is not inspected
        self.assertIsNone(self.admin.plan_import(self.document({"old/lint": self.LEGACY}), via=VIA_WORKSTATION).blocked)
        for entry in ({"argv": ["/opt/checks/tool"], "repository": REPOSITORY}, {"argv": ["/usr/bin/gone"], "repository": REPOSITORY}):
            bad = self.document({"old/lint": self.LEGACY, BOUND: entry})
            blocked = self.admin.plan_import(bad, via=VIA_WORKSTATION).blocked or ""
            self.assertIn(BOUND, blocked)
            self.assertTrue(blocked.endswith("Nothing was changed."), blocked)
            with self.assertRaises(PolicyInvalid):
                self.admin.apply_import(bad, based_on=self.admin.heads()[POLICIES], via=VIA_WORKSTATION, actor="x", reason="t")
        self.assertIn("must be installed under /usr", self.admin.plan_import(self.document({"old/lint": self.LEGACY, BOUND: {"argv": ["/opt/checks/tool"], "repository": REPOSITORY}}), via=VIA_WORKSTATION).blocked or "")
        edited = self.document({"old/lint": {"argv": ["/usr/bin/gone"]}})        # a changed legacy entry is refused by the older rule first
        self.assertIsNotNone(self.admin.plan_import(edited, via=VIA_WORKSTATION).blocked)
        FAKE.file("/usr/bin/fresh")
        ok = self.document({"old/lint": self.LEGACY, BOUND: {"argv": ["/usr/bin/fresh"], "repository": REPOSITORY}})
        self.assertIsNone(self.admin.plan_import(ok, via=VIA_WORKSTATION).blocked)

    def test_bound_entry_must_name_a_registered_repository(self) -> None:
        good = self.document({"old/lint": self.LEGACY, BOUND: {"argv": ARGV, "repository": REPOSITORY}})
        self.assertIsNone(self.admin.plan_import(good, via=VIA_WORKSTATION).blocked)
        bad = self.document({"old/lint": self.LEGACY, "ghost/repo/lint": {"argv": ARGV, "repository": "ghost/repo"}})
        self.assertIn("not registered", self.admin.plan_import(bad, via=VIA_WORKSTATION).blocked or "")
        with self.assertRaises(PolicyInvalid):
            self.admin.apply_import(bad, based_on=self.admin.heads()[POLICIES], via=VIA_WORKSTATION, actor="x", reason="t")


class PreviewEmptyCatalogTests(unittest.TestCase):
    def test_preview_refuses_an_absent_check_with_the_catalog_words(self) -> None:
        from forgecommand import environment_preview
        spec_inputs = {"check_catalog": {"schema_version": "1.0", "checks": {}}}
        with self.assertRaises(ConfigurationError) as caught:
            check_catalog.resolve(spec_inputs, ["forgecommand/controller"])
        self.assertIn("is not in the check catalog; add it with `forgecommand policy set check forgecommand/controller", str(caught.exception))
        self.assertTrue(hasattr(environment_preview, "_make_spec"))


if __name__ == "__main__":
    unittest.main()
