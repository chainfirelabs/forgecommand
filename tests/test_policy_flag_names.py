"""FC-37.9 (D-162): neutral names for three policy flags, with the recorded spelling frozen.

``codex_can_push``, ``require_codex_review`` and ``codex_high_review`` became ``assistant_can_push``, ``require_model_review`` and ``model_review_high``.  Files, stored documents and
recorded effective policies from earlier releases hold the earlier spellings and cannot be rewritten (the ledger replays each row's digest over its bytes), so:

* in memory, in the shipped file, on the Admin page and in documentation the flags have the neutral names;
* a recorded effective policy is written, hashed and read back in the earlier spelling, so no digest moves and a rollback stays safe;
* layer digests are taken over the earlier spelling, so renaming a key in a file changes no digest;
* a file that sets both spellings of one flag to different values disagrees with itself and is refused everywhere.

The earlier spellings are written out in full in this module on purpose: it is the one place besides ``legacy_translation`` that must name them, and its own copy of the table keeps
the tests independent of the table they check.  The golden digests below were computed at ``a99c0e3``, before any code of this package changed.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import shutil
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from forgecommand import legacy_translation as legacy
from forgecommand import policy_rules as rules
from forgecommand import profiles
from forgecommand.cli import main
from forgecommand.controller import Controller
from forgecommand.environment_contracts import payload_sha256
from forgecommand.errors import PolicyBlocked
from forgecommand.groups import Groups
from forgecommand.policy import PolicyEngine
from forgecommand.policy_admin import VIA_ADMIN_PAGE, VIA_WORKSTATION, PolicyAdmin, PolicyChangeError
from forgecommand.policy_store import POLICIES, PolicyInvalid, PolicyStore, describe_change, policies_problems
from forgecommand.profiles import (
    EffectivePolicy, OperatingPolicyRefusal, effective_policy_for, parse_operating_profile, parse_repository_profile,
)
from tests import fast_fixtures, policy_helpers
from tests.intent_world import REPOSITORY, IntentWorld
from tests.test_fresh_install import ExistingInstallationShapeTests
from tests.test_policy_changes import ChangeWorld

ROOT = Path(__file__).resolve().parents[1]
SHIPPED = json.loads((ROOT / "config" / "policies.json").read_text(encoding="utf-8"))
OLD_POLICIES = ExistingInstallationShapeTests.OLD_POLICIES          # the upgrade proof: an installation whose files use the earlier spelling

# This module's own copy of the table: earlier spelling -> neutral name.
EARLIER = {"codex_can_push": "assistant_can_push", "require_codex_review": "require_model_review", "codex_high_review": "model_review_high"}
NEUTRAL = {neutral: earlier for earlier, neutral in EARLIER.items()}
SECTION = {"assistant_can_push": "permissions", "require_model_review": "requirements", "model_review_high": "requirements"}
STYLES = ("earlier", "neutral", "both")
RISKS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

# A repository profile that mixes the three flags, with the operating profiles it uses, written in the earlier spelling.
OPERATING_TIGHT = {"schema_version": "1.0", "profile_id": "tight-v1", "version": "1",
                   "requirements": {"require_codex_review": True, "codex_high_review": False, "human_approval": True},
                   "permissions": {"codex_can_push": False, "workers_can_push": False, "publish": True}}
OPERATING_KEEP = {"schema_version": "1.0", "profile_id": "keep-v1", "version": "1", "requirements": {"codex_high_review": True}, "permissions": {"codex_can_push": True}}
MIXED = {"schema_version": "1.0", "profiles": {
    "mixed": {"workers_can_push": False, "codex_can_push": True, "controller_can_push": True, "require_codex_review": False, "codex_high_review": True, "operating_profile": "tight-v1"},
    "keep": {"workers_can_push": False, "codex_can_push": True, "controller_can_push": True, "operating_profile": "keep-v1"}},
    "operating_profiles": {"tight-v1": OPERATING_TIGHT, "keep-v1": OPERATING_KEEP}}


def respell(mapping: dict, style: str) -> dict:
    """``mapping`` with the three flags under the earlier spelling, the neutral name, or both (equal values)."""
    out: dict = {}
    for key, value in mapping.items():
        neutral = EARLIER.get(key, key)
        if neutral not in NEUTRAL:
            out[key] = value
            continue
        if style in {"earlier", "both"}:
            out[NEUTRAL[neutral]] = value
        if style in {"neutral", "both"}:
            out[neutral] = value
    return out


def respell_document(document: dict, style: str) -> dict:
    result = copy.deepcopy(document)
    result["profiles"] = {name: respell(body, style) for name, body in document.get("profiles", {}).items()}
    if "operating_profiles" in document:
        result["operating_profiles"] = {name: {**entry, **{section: respell(entry[section], style) for section in ("requirements", "permissions") if section in entry}}
                                        for name, entry in document["operating_profiles"].items()}
    return result


def policy_for(body: dict, **document) -> EffectivePolicy:
    return effective_policy_for({"schema_version": "1.0", "profiles": {"p": body}, **document}, "p")


def disagreeing(flag: str, earlier_value: bool = True) -> dict:
    """The flag set under both spellings with different values."""
    return {NEUTRAL[flag]: earlier_value, flag: not earlier_value}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


GOLDEN_REPOSITORY = {
    'mixed/keep': '98d44e79e280dfe12b4ac6aa50d5e9a0c62a16f73faaaffe35f4a5469a26293d',
    'mixed/mixed': '56cb8a0bffce64c9175aa9ce8effbf7f9e8599a1b2482c556297ffab9f39f476',
    'old/chainfire_internal': '37d034529d20438f14058cf2811a71b9d6c503152520781c666b01c20ee355b2',
    'old/orchestrator_core': 'f6405bdd94c3d6b24cb841c782cfd834647e18def9e82313896e51dee5ccca07',
    'shipped/internal_reviewed': '37d034529d20438f14058cf2811a71b9d6c503152520781c666b01c20ee355b2',
    'shipped/orchestrator_core': '041b00d30895842ac2e014e598c3643f0ef87abf4d4057228fa5bd0ef31b73c7',      # the shipped profile stopped setting the retired flag
    'shipped/personal_private': '06e99e9025bc279758e537a96855dd2fc48a44e9903bf3e4578e24c046031ea1',
    'shipped/personal_public': 'd3338010c5b2bb17316dec8e48bd396cb6e4ec5f88917054b59ab6a6771bd10a',
}

GOLDEN_OPERATING = {
    'keep-v1': '679579dd78b25607614000090684b0ccf31d3366b3da0c39a1f28dd9277f20f0',
    'tight-v1': '6a59f7ec5f7abff2c54c0a222a754138788cb452c8fbdd53947ba405d3f1bb2d',
}

GOLDEN_EFFECTIVE = {
    'mixed/keep': '19755515f5658c637070c38651bb4208e3f5789b52715019c004856da5ba2e4b',
    'mixed/mixed': '909cfceb34c0329d5d0ca625c0e0c87838dc85992f690b605c924c1c05bde4d7',
    'old/chainfire_internal': 'dca8101e9aa09fbcfb9b00886bd26dcf25bc4cf248d707085d59ba6a7b24d3c5',
    'old/orchestrator_core': '91c5082cfdbc64574618a73a7755c2dae35c2c9d92fbf6e14594f9cb2a38f2ac',
    'shipped/internal_reviewed': '4ebcaf4ad47741f1a0f5779d66eb87ba9d3a2c52a18e1e9a2163104f2b38f687',
    'shipped/orchestrator_core': 'a19512d80c4cb17e9d3eba2430be4d847d573483dc16469e65e42cfa3ed552d2',
    'shipped/personal_private': '0da191bb9fbba5ac9d17aa44b8cfc3a924b7fc9d9325739e7cae34465a50751a',
    'shipped/personal_public': '58af4a44989bd0d95d5cd40835ffe76d3e51e85472bdc4b6baa100098b6068d6',
}

RECORDED_ROW_OLD_PROFILE = (
    'dca8101e9aa09fbcfb9b00886bd26dcf25bc4cf248d707085d59ba6a7b24d3c5',
    '{"components":{"operating_profile":null,"repository_profile":{"digest":"37d034529d20438f14058cf2811a71b9d6c503152520781c666b01c20ee355b2","id":"chainfire_internal"},"security_floor":{"digest":"7059b158d9cea54b618f657c4208bb74906b162e5fa09dd4f67377d4bcb8a51e"}},"policy":{"allowlists":{},"capacity_pools":[],"flags":{"allow_no_model_review":false,"allow_public_sync":false,"automatic_self_deployment":false,"codex_can_push":false,"codex_high_review":false,"controller_can_push":true,"direct_main_push":false,"human_approval":false,"human_approval_high":false,"require_codex_review":true,"require_full_verification":true,"require_publication_review":false,"require_qualified_dispatch":true,"require_secret_scan":true,"require_sensitive_content_scan":false,"restricted_parallelism":false,"self_merge":false,"simulation_required":false,"workers_can_push":false},"invariants":{"changed_work_requires_human":true,"critical_requires_human":true,"shadow_blocks_remote_writes":true},"limits":{},"minimum_review_mode":null,"minimum_verification":"FULL","publish_permitted":true,"retry":{},"review_policy":null},"schema_version":"1.0"}')

RECORDED_ROW_MIXED = (
    '909cfceb34c0329d5d0ca625c0e0c87838dc85992f690b605c924c1c05bde4d7',
    '{"components":{"operating_profile":{"digest":"6a59f7ec5f7abff2c54c0a222a754138788cb452c8fbdd53947ba405d3f1bb2d","id":"tight-v1","version":"1"},"repository_profile":{"digest":"56cb8a0bffce64c9175aa9ce8effbf7f9e8599a1b2482c556297ffab9f39f476","id":"mixed"},"security_floor":{"digest":"7059b158d9cea54b618f657c4208bb74906b162e5fa09dd4f67377d4bcb8a51e"}},"policy":{"allowlists":{},"capacity_pools":[],"flags":{"allow_no_model_review":false,"allow_public_sync":false,"automatic_self_deployment":false,"codex_can_push":false,"codex_high_review":true,"controller_can_push":true,"direct_main_push":false,"human_approval":true,"human_approval_high":false,"require_codex_review":true,"require_full_verification":false,"require_publication_review":false,"require_qualified_dispatch":false,"require_secret_scan":false,"require_sensitive_content_scan":false,"restricted_parallelism":false,"self_merge":false,"simulation_required":false,"workers_can_push":false},"invariants":{"changed_work_requires_human":true,"critical_requires_human":true,"shadow_blocks_remote_writes":true},"limits":{},"minimum_review_mode":null,"minimum_verification":"STANDARD","publish_permitted":true,"retry":{},"review_policy":null},"schema_version":"1.0"}')
class FixtureSelfCheckTests(unittest.TestCase):
    def test_the_spelling_helper_really_produces_each_spelling(self) -> None:
        body = {"assistant_can_push": True, "require_model_review": False, "model_review_high": True, "human_approval": True}
        earlier, neutral, both = (respell(body, style) for style in STYLES)
        self.assertEqual({"codex_can_push", "require_codex_review", "codex_high_review", "human_approval"}, set(earlier))
        self.assertEqual({"assistant_can_push", "require_model_review", "model_review_high", "human_approval"}, set(neutral))
        self.assertEqual(set(earlier) | set(neutral), set(both))
        self.assertEqual({"codex_can_push": True, "require_codex_review": False, "codex_high_review": True, "human_approval": True}, earlier)

    def test_the_table_under_test_is_the_table_this_module_expects(self) -> None:
        self.assertEqual(EARLIER, dict(legacy.POLICY_FLAG_RENAMES))
        self.assertEqual(NEUTRAL, dict(legacy.RECORDED_POLICY_FLAGS))
        for name in (*profiles.PERMISSION_FLAGS, *profiles.REQUIREMENT_FLAGS, *profiles.FLAG_ENFORCEMENT, *rules.AUTHORITY_FLAGS):
            self.assertNotIn(name, EARLIER)
        for neutral in NEUTRAL:
            self.assertEqual(neutral not in profiles.RETIRED_REQUIREMENT_FLAGS, neutral in profiles.FLAG_ENFORCEMENT)
        self.assertIn("assistant_can_push", rules.AUTHORITY_FLAGS)
        self.assertTrue(set(EARLIER) <= profiles.PROFILE_KEYS)
        self.assertEqual({"assistant_push", "codex_push"}, {"assistant_push", "codex_push"} & profiles.REMOTE_WRITE_OPERATIONS)

    def test_the_helper_is_pure_and_reads_equal_pairs_as_one_flag(self) -> None:
        body = {"codex_can_push": True, "assistant_can_push": True, "require_codex_review": False, "human_approval": True}
        before = copy.deepcopy(body)
        neutral, conflicts = legacy.neutral_flags(body)
        self.assertEqual(before, body, "the input is not changed")
        self.assertEqual(({"assistant_can_push": True, "require_model_review": False, "human_approval": True}, ()), (neutral, conflicts))
        self.assertEqual({"codex_can_push": True, "require_codex_review": False, "human_approval": True}, legacy.recorded_flags(body))
        self.assertEqual(before, body)
        _neutral, conflicts = legacy.neutral_flags({"codex_can_push": True, "assistant_can_push": False})
        self.assertEqual((("codex_can_push", "assistant_can_push"),), conflicts)
        _neutral, conflicts = legacy.neutral_flags({"codex_can_push": 1, "assistant_can_push": True})
        self.assertEqual((("codex_can_push", "assistant_can_push"),), conflicts, "1 and true are not the same value")
        self.assertEqual(("codex_can_push", "assistant_can_push"), legacy.spellings_to_write({"codex_can_push": True, "assistant_can_push": True}, "assistant_can_push"))


class GoldenDigestTests(unittest.TestCase):
    """Essential test 1: every layer digest and effective digest is the literal computed at the baseline, whatever the spelling."""

    DOCUMENTS = {"shipped": SHIPPED, "old": OLD_POLICIES, "mixed": MIXED}

    def test_repository_and_effective_digests_are_the_baseline_literals_for_the_earlier_neutral_and_both_spellings(self) -> None:
        for label, base in self.DOCUMENTS.items():
            for style in STYLES:
                document = respell_document(base, style)
                for name, body in document["profiles"].items():
                    with self.subTest(document=label, style=style, profile=name):
                        self.assertEqual(GOLDEN_REPOSITORY[f"{label}/{name}"], parse_repository_profile(name, body).digest)
                        self.assertEqual(GOLDEN_EFFECTIVE[f"{label}/{name}"], effective_policy_for(document, name).digest)

    def test_operating_profile_digests_are_the_baseline_literals_for_every_spelling(self) -> None:
        for style in STYLES:
            for key, entry in respell_document(MIXED, style)["operating_profiles"].items():
                with self.subTest(style=style, profile=key):
                    self.assertEqual(GOLDEN_OPERATING[key], parse_operating_profile(entry, key=key).digest)
        composed = effective_policy_for(respell_document(MIXED, "neutral"), "mixed")
        self.assertEqual(GOLDEN_OPERATING["tight-v1"], composed.operating_profile_digest)
        self.assertEqual(GOLDEN_REPOSITORY["mixed/mixed"], composed.repository_profile_digest)

    def test_the_shipped_file_as_it_now_stands_still_has_the_baseline_digests(self) -> None:
        for name in SHIPPED["profiles"]:
            with self.subTest(profile=name):
                self.assertEqual(GOLDEN_EFFECTIVE[f"shipped/{name}"], effective_policy_for(SHIPPED, name).digest)
                self.assertEqual(GOLDEN_REPOSITORY[f"shipped/{name}"], parse_repository_profile(name, SHIPPED["profiles"][name]).digest)

    def test_the_layers_of_a_renamed_file_are_not_the_hash_of_the_raw_bytes(self) -> None:
        # The digest is taken over the recorded spelling; hashing the neutral body as written would give a different value.
        body = SHIPPED["profiles"]["internal_reviewed"]
        self.assertNotEqual(payload_sha256(body), parse_repository_profile("internal_reviewed", body).digest)
        self.assertEqual(payload_sha256(respell(body, "earlier")), parse_repository_profile("internal_reviewed", body).digest)


class RecordedRowTests(unittest.TestCase):
    """Essential test 2: a policy recorded at the baseline loads, and writes back the same bytes and digest; a neutral name in a recorded row is damage."""

    ROWS = {"old profile": (RECORDED_ROW_OLD_PROFILE, OLD_POLICIES, "chainfire_internal"), "mixed with an operating profile": (RECORDED_ROW_MIXED, MIXED, "mixed")}

    def test_a_baseline_row_loads_and_writes_back_identical_bytes_and_digest(self) -> None:
        for label, ((digest, text), _document, _name) in self.ROWS.items():
            with self.subTest(label):
                payload = json.loads(text)
                self.assertEqual(digest, payload_sha256(payload), "the ledger replay check")
                policy = EffectivePolicy.from_payload(payload)
                self.assertEqual(text, policy.payload_json())
                self.assertEqual(digest, policy.digest)
                self.assertTrue({"assistant_can_push", "require_model_review", "model_review_high"} <= set(policy.flags), "in memory the flags have the neutral names")
                self.assertEqual(set(), set(EARLIER) & set(policy.flags))

    def test_a_policy_composed_from_any_spelling_records_the_baseline_bytes(self) -> None:
        for label, ((digest, text), document, name) in self.ROWS.items():
            for style in STYLES:
                with self.subTest(label, style=style):
                    composed = effective_policy_for(respell_document(document, style), name)
                    self.assertEqual(text, composed.payload_json())
                    self.assertEqual(digest, composed.digest)

    def test_the_recorded_form_never_holds_a_neutral_name_and_the_display_form_never_holds_an_earlier_one(self) -> None:
        composed = effective_policy_for(respell_document(OLD_POLICIES, "neutral"), "chainfire_internal")
        recorded, shown = composed.payload_json(), json.dumps(composed.neutral_payload())
        for earlier, neutral in EARLIER.items():
            self.assertNotIn(neutral, recorded)
            self.assertNotIn(earlier, shown)
        self.assertTrue(set(EARLIER) <= set(composed.to_payload()["policy"]["flags"]))
        self.assertTrue(set(NEUTRAL) <= set(composed.neutral_payload()["policy"]["flags"]))
        self.assertEqual(composed.digest, payload_sha256(composed.to_payload()))
        self.assertNotEqual(composed.digest, payload_sha256(composed.neutral_payload()), "the digest is over the recorded spelling, not the displayed one")

    def test_a_neutral_name_in_a_recorded_row_is_damage_whether_it_replaces_or_joins_the_earlier_one(self) -> None:
        payload = json.loads(RECORDED_ROW_OLD_PROFILE[1])
        for earlier, neutral in EARLIER.items():
            replaced = copy.deepcopy(payload)
            replaced["policy"]["flags"][neutral] = replaced["policy"]["flags"].pop(earlier)
            joined = copy.deepcopy(payload)
            joined["policy"]["flags"][neutral] = joined["policy"]["flags"][earlier]
            for label, damaged in (("replaced", replaced), ("joined", joined)):
                with self.subTest(flag=neutral, how=label), self.assertRaisesRegex(OperatingPolicyRefusal, "recorded effective policy is damaged"):
                    EffectivePolicy.from_payload(damaged)


class BehaviourMatrixTests(unittest.TestCase):
    """Essential test 3: the earlier, neutral and both-equal spellings give the same decisions for each flag, risk and operation."""

    def decisions(self, flag: str, value: bool, style: str) -> dict:
        body = respell({flag: value}, style)
        effective = policy_for(body)
        engine = PolicyEngine({"schema_version": "1.0", "profiles": {"p": body}})
        out: dict = {}
        for operation in ("assistant_push", "codex_push", "push"):
            decision = effective.decide(operation, risk="LOW", visibility="private")
            out[("decide", operation)] = (decision.allowed, decision.reasons)
            out[("shadow", operation)] = effective.decide(operation, risk="LOW", visibility="private", shadow=True).reasons
            out[("refusal", operation)] = effective.remote_write_refusal(operation, risk="LOW", visibility="private", shadow=False)
            for risk in RISKS:
                verdict = engine.evaluate("p", operation=operation, risk=risk, visibility="private")
                out[("engine", operation, risk)] = (verdict.allowed, verdict.reasons)
        for risk in RISKS:
            out[("review", risk)] = effective.model_review_required(risk)
        return out

    def test_every_spelling_decides_alike_and_as_the_flag_says(self) -> None:
        for flag in NEUTRAL:
            for value in (True, False):
                results = {style: self.decisions(flag, value, style) for style in STYLES}
                with self.subTest(flag=flag, value=value):
                    self.assertEqual(results["earlier"], results["neutral"])
                    self.assertEqual(results["earlier"], results["both"])

    def test_the_decisions_are_what_each_flag_means(self) -> None:
        for style in STYLES:
            granted = self.decisions("assistant_can_push", True, style)
            withheld = self.decisions("assistant_can_push", False, style)
            for operation in ("assistant_push", "codex_push"):
                with self.subTest(style=style, operation=operation):
                    self.assertEqual((True, ()), granted[("decide", operation)])
                    self.assertEqual((False, ("the assistant cannot push",)), withheld[("decide", operation)])
                    self.assertEqual(("remote writes are disabled in SHADOW mode",), granted[("shadow", operation)], "SHADOW refuses regardless")
                    self.assertIsNone(granted[("refusal", operation)])
                    self.assertEqual("the assistant cannot push", withheld[("refusal", operation)])
                    self.assertEqual((False, ("the assistant cannot push",)), withheld[("engine", operation, "LOW")])
                    self.assertEqual((True, ()), granted[("engine", operation, "LOW")])
            self.assertEqual((False, ("controller remote writes disabled by policy",)), withheld[("decide", "push")], "the other push flag is untouched")
            every = self.decisions("require_model_review", True, style)
            high = self.decisions("model_review_high", True, style)
            off = self.decisions("model_review_high", False, style)
            self.assertEqual([True] * 4, [every[("review", risk)] for risk in RISKS])
            self.assertEqual([False] * 4, [high[("review", risk)] for risk in RISKS], "the retired flag changes no review")
            self.assertEqual([False] * 4, [off[("review", risk)] for risk in RISKS])

    def test_an_unset_flag_withholds_the_push_and_asks_for_no_model_review(self) -> None:
        effective = policy_for({})
        self.assertFalse(effective.decide("assistant_push", risk="LOW", visibility="private").allowed)
        self.assertFalse(effective.decide("codex_push", risk="LOW", visibility="private").allowed)
        self.assertEqual([False] * 4, [effective.model_review_required(risk) for risk in RISKS])

    def test_the_refusal_names_no_vendor(self) -> None:
        effective = policy_for({})
        engine = PolicyEngine({"schema_version": "1.0", "profiles": {"p": {}}})
        for operation in ("assistant_push", "codex_push"):
            for reason in (*effective.decide(operation, risk="LOW", visibility="private").reasons, *engine.evaluate("p", operation=operation, risk="LOW", visibility="private").reasons):
                self.assertEqual("the assistant cannot push", reason)

    def test_both_push_operations_are_remote_writes_that_shadow_blocks(self) -> None:
        everything = {flag: True for flag in profiles.PERMISSION_FLAGS}
        effective = policy_for(everything)
        for operation in ("assistant_push", "codex_push"):
            self.assertEqual(("remote writes are disabled in SHADOW mode",), effective.decide(operation, risk="LOW", visibility="private", shadow=True).reasons)


class RetiredReviewFlagTests(unittest.TestCase):
    """The HIGH-work review flag is retired under both names: it still loads, and it changes no decision."""

    def test_a_profile_that_still_sets_the_flag_loads_and_the_flag_changes_no_decision(self) -> None:
        for name in ("model_review_high", "codex_high_review"):
            for value in (True, False):
                with self.subTest(name=name, value=value):
                    effective = policy_for({name: value, "require_model_review": False})
                    for risk in ("HIGH", "CRITICAL"):
                        self.assertFalse(effective.model_review_required(risk), "the retired flag forces no model review")
                        self.assertTrue(effective.human_gate(risk=risk, changed=True), "HIGH and CRITICAL work still stops at a person")
                    self.assertTrue(policy_for({name: value, "require_model_review": True}).model_review_required("LOW"))

    def test_the_flag_is_not_a_requirement_people_can_see_or_set(self) -> None:
        self.assertNotIn("model_review_high", profiles.ACTIVE_REQUIREMENT_FLAGS)
        self.assertNotIn("model_review_high", profiles.FLAG_ENFORCEMENT)
        for view in (rules.view_of_policy_profile({"model_review_high": True}), rules.view_of_operating_profile({"requirements": {"model_review_high": True}})):
            self.assertNotIn("model_review_high", view["requirements"])
        self.assertNotIn("model_review_high", rules.view_of_effective(policy_for({"model_review_high": True}))["requirements"])


class RetiredReviewFlagDoctorTests(unittest.TestCase):
    """Doctor says once, per profile, that a profile still sets the retired flag, and the note changes no result."""

    def notes(self, body: dict) -> list:
        from forgecommand import doctor
        return doctor.retired_flag_diagnostics(body)

    def test_a_profile_that_still_sets_the_flag_gets_one_plain_note_naming_it(self) -> None:
        from forgecommand import doctor
        for name in ("model_review_high", "codex_high_review"):
            for value in (True, False):
                with self.subTest(name=name, value=value):
                    notes = self.notes({"profiles": {"tight-v1": {name: value}, "loose-v1": {"require_model_review": True}}})
                    self.assertEqual(1, len(notes))
                    reason = notes[0].reason
                    self.assertEqual(reason, doctor.RETIRED_FLAG_NOTE.format(profile="tight-v1"))
                    self.assertEqual(1, reason.count("no longer does anything"))
                    self.assertIn('"tight-v1"', reason)
                    self.assertNotIn("loose-v1", reason)
                    self.assertNotIn("/", reason)
                    self.assertEqual("HEALTHY", notes[0].status)

    def test_an_operating_profile_that_sets_the_flag_is_named_too(self) -> None:
        notes = self.notes({"operating_profiles": {"tight-v1": {"requirements": {"model_review_high": False}}}})
        self.assertEqual(1, len(notes))
        self.assertIn('"tight-v1"', notes[0].reason)

    def test_no_note_without_the_flag(self) -> None:
        self.assertEqual([], self.notes({"profiles": {"tight-v1": {"require_model_review": True}}}))
        self.assertEqual([], self.notes({}))
        self.assertEqual([], self.notes(None))


class RunDoctorRetiredFlagWiringTests(unittest.TestCase):
    """The whole doctor report carries the retired-flag note: run_doctor must plug retired_flag_diagnostics in."""

    def setUp(self) -> None:
        import tempfile
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def build(self, *, sets_flag: bool) -> None:
        self.root = Path(self.temp.name) / ("flag" if sets_flag else "plain")      # (a fresh install each time: an installation keeps the policy document it first loaded)
        shutil.copytree(ROOT / "config", self.root / "config")
        fast_fixtures.fill_agent_paths(self.root / "config")
        if sets_flag:
            path = self.root / "config" / "policies.json"
            body = json.loads(path.read_text(encoding="utf-8"))
            body["profiles"]["example-profile-v1"] = {"require_model_review": True, "model_review_high": True}
            path.write_text(json.dumps(body), encoding="utf-8")
        self.controller = Controller.from_root(self.root)

    def report(self) -> list:
        from unittest.mock import patch
        from forgecommand.doctor import run_doctor
        with patch("forgecommand.doctor.shutil.which", return_value="/usr/bin/omp"), patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "ok")), \
                patch("forgecommand.doctor.endpoint_healthy", side_effect=AssertionError("no model server to probe")):
            return [check for check in run_doctor(self.controller)["checks"] if check["check_id"] == "policy.retired_flag"]

    def test_run_doctor_reports_the_note_for_a_profile_that_sets_the_flag_and_none_otherwise(self) -> None:
        from forgecommand import doctor
        self.build(sets_flag=False)
        self.assertEqual([], self.report(), "the shipped profiles do not set the retired flag")
        self.build(sets_flag=True)
        found = self.report()
        self.assertEqual(1, len(found))
        self.assertEqual("HEALTHY", found[0]["status"])
        self.assertEqual(doctor.RETIRED_FLAG_NOTE.format(profile="example-profile-v1"), found[0]["reason"])
        self.assertEqual(1, found[0]["reason"].count("example-profile-v1"))
        self.assertNotIn("/", found[0]["reason"])


class ConflictTests(unittest.TestCase):
    """Essential test 4 (the parts that need no database): a flag set under both spellings with different values is refused wherever a raw body is read."""

    def cases(self):
        return [(flag, value) for flag in NEUTRAL for value in (True, False)]

    def operating(self, flag: str, value: bool) -> dict:
        return {"schema_version": "1.0", "profile_id": "o-v1", "version": "1", SECTION[flag]: disagreeing(flag, value)}

    def check_names_both(self, text: str, flag: str) -> None:
        self.assertIn(repr(NEUTRAL[flag]), text)
        self.assertIn(repr(flag), text)
        self.assertIn("different values", text)

    def test_the_repository_parser_refuses_naming_both_keys_and_what_to_do(self) -> None:
        for flag, value in self.cases():
            with self.subTest(flag=flag, earlier=value), self.assertRaises(OperatingPolicyRefusal) as caught:
                parse_repository_profile("p", disagreeing(flag, value))
            self.check_names_both(str(caught.exception), flag)
            self.assertIn("Keep one of the two keys", str(caught.exception))
            self.assertIn("No new work is claimed", str(caught.exception))
            self.assertEqual("operating_profile_invalid", caught.exception.code)

    def test_the_operating_parser_refuses_in_requirements_and_in_permissions(self) -> None:
        for flag, value in self.cases():
            with self.subTest(flag=flag, earlier=value), self.assertRaises(OperatingPolicyRefusal) as caught:
                parse_operating_profile(self.operating(flag, value), key="o-v1")
            self.check_names_both(str(caught.exception), flag)
            self.assertIn("o-v1", str(caught.exception))

    def test_composition_refuses_a_conflict_in_either_layer(self) -> None:
        for flag, value in self.cases():
            with self.subTest(layer="repository", flag=flag), self.assertRaisesRegex(OperatingPolicyRefusal, "different values"):
                policy_for(disagreeing(flag, value))
            with self.subTest(layer="operating", flag=flag), self.assertRaisesRegex(OperatingPolicyRefusal, "different values"):
                policy_for({"operating_profile": "o-v1"}, operating_profiles={"o-v1": self.operating(flag, value)})

    def test_the_policy_engine_blocks_every_operation_naming_both_keys(self) -> None:
        for flag, value in self.cases():
            engine = PolicyEngine({"schema_version": "1.0", "profiles": {"p": disagreeing(flag, value)}})
            for operation in ("assistant_push", "codex_push", "push", "review"):
                with self.subTest(flag=flag, operation=operation), self.assertRaises(PolicyBlocked) as caught:
                    engine.evaluate("p", operation=operation, risk="LOW", visibility="private")
                self.check_names_both(str(caught.exception), flag)

    def test_the_document_check_lists_the_conflict_in_either_layer(self) -> None:
        for flag, value in self.cases():
            repository = policies_problems({"schema_version": "1.0", "profiles": {"p": disagreeing(flag, value)}})
            operating = policies_problems({"schema_version": "1.0", "profiles": {"p": {"operating_profile": "o-v1"}}, "operating_profiles": {"o-v1": self.operating(flag, value)}})
            for layer, problems in (("repository", repository), ("operating", operating)):
                with self.subTest(layer=layer, flag=flag):
                    self.assertEqual(1, len(problems), problems)
                    self.check_names_both(problems[0], flag)

    def test_equal_pairs_and_either_single_spelling_are_accepted_everywhere(self) -> None:
        for flag in NEUTRAL:
            for style in STYLES:
                for value in (True, False):
                    body = respell({flag: value}, style)
                    entry = {"schema_version": "1.0", "profile_id": "o-v1", "version": "1", SECTION[flag]: respell({flag: value}, style)}
                    with self.subTest(flag=flag, style=style, value=value):
                        parse_repository_profile("p", body)
                        parse_operating_profile(entry, key="o-v1")
                        self.assertEqual([], policies_problems({"schema_version": "1.0", "profiles": {"p": {**body, "operating_profile": "o-v1"}}, "operating_profiles": {"o-v1": entry}}))
                        self.assertEqual(value, policy_for(body).flags[flag])

    def test_a_flag_of_the_wrong_type_is_refused_naming_the_key_as_written(self) -> None:
        for flag in NEUTRAL:
            for key in (flag, NEUTRAL[flag]):
                with self.subTest(key=key), self.assertRaisesRegex(OperatingPolicyRefusal, rf"key '{key}' must be true or false"):
                    parse_repository_profile("p", {key: "yes"})


class ConflictInRuleViewsTests(unittest.TestCase):
    """A disagreeing body must never read as safe: a permission reads as granted and a requirement as off, so the changes that matter are listed."""

    def test_a_disagreeing_permission_reads_as_granted_and_a_disagreeing_requirement_as_off(self) -> None:
        for earlier in (True, False):          # whichever spelling says which
            profile = rules.view_of_policy_profile({**disagreeing("assistant_can_push", earlier), **disagreeing("require_model_review", earlier), **disagreeing("model_review_high", earlier)})
            entry = rules.view_of_operating_profile({"permissions": disagreeing("assistant_can_push", earlier),
                                                     "requirements": {**disagreeing("require_model_review", earlier), **disagreeing("model_review_high", earlier)}})
            with self.subTest(earlier=earlier):
                self.assertTrue(profile["permissions"]["assistant_can_push"])
                self.assertFalse(profile["requirements"]["require_model_review"])
                self.assertNotIn("model_review_high", profile["requirements"])
                self.assertTrue(entry["permissions"]["assistant_can_push"], "a disagreeing permission is not read as withheld")
                self.assertFalse(entry["requirements"]["require_model_review"])
                self.assertNotIn("model_review_high", entry["requirements"])

    def test_the_workstation_judgement_fires_for_a_disagreeing_grant_in_a_new_profile_an_existing_one_and_the_operating_loop(self) -> None:
        for value in (True, False):
            body = disagreeing("assistant_can_push", value)
            self.assertEqual(["the new profile n grants assistant_can_push"], rules.workstation_only_reasons({"profiles": {}}, {"profiles": {"n": body}}))
            self.assertEqual(["the profile n grants assistant_can_push"], rules.workstation_only_reasons({"profiles": {"n": {}}}, {"profiles": {"n": body}}))
            before = {"operating_profiles": {"o-v1": {"permissions": {"codex_can_push": False}}}}
            after = {"operating_profiles": {"o-v1": {"permissions": body}}}
            self.assertEqual(["the operating profile o-v1 no longer withholds assistant_can_push"], rules.workstation_only_reasons(before, after))

    def test_a_disagreeing_requirement_that_was_on_is_listed_as_switched_off(self) -> None:
        for flag in ("require_model_review",):
            found = rules.weakened_rules(rules.view_of_policy_profile({flag: True}), rules.view_of_policy_profile(disagreeing(flag, True)), where="profile p")
            self.assertEqual([("requirement_off", flag)], [(item["kind"], item["rule"]) for item in found])


class WorkstationOnlySpellingTests(unittest.TestCase):
    """Essential test 5: an authority flag written in the earlier spelling is still an authority flag, and a rename alone is no change."""

    def reasons(self, before: dict | None, after: dict) -> list:
        return rules.workstation_only_reasons({"profiles": {"p": before}} if before is not None else {"profiles": {}}, {"profiles": {"p": after}})

    def test_a_grant_in_the_earlier_spelling_is_workstation_only_for_a_new_profile_and_an_existing_one(self) -> None:
        for style in ("earlier", "both"):
            granted = respell({"assistant_can_push": True}, style)
            with self.subTest(style=style):
                self.assertEqual(["the new profile p grants assistant_can_push"], self.reasons(None, granted))
                self.assertEqual(["the profile p grants assistant_can_push"], self.reasons({}, granted))
                self.assertEqual(["the profile p grants assistant_can_push"], self.reasons({"codex_can_push": False}, granted))

    def test_a_change_of_value_across_a_rename_is_a_grant_in_both_directions_of_rename(self) -> None:
        self.assertEqual(["the profile p grants assistant_can_push"], self.reasons({"codex_can_push": False}, {"assistant_can_push": True}))
        self.assertEqual(["the profile p grants assistant_can_push"], self.reasons({"assistant_can_push": False}, {"codex_can_push": True}))

    def test_a_rename_alone_gives_no_reason_and_no_weakened_rule(self) -> None:
        for flag in NEUTRAL:
            for value in (True, False):
                for before_style, after_style in (("earlier", "neutral"), ("neutral", "earlier"), ("earlier", "both"), ("both", "neutral")):
                    before, after = respell({flag: value}, before_style), respell({flag: value}, after_style)
                    with self.subTest(flag=flag, value=value, change=f"{before_style}->{after_style}"):
                        self.assertEqual([], self.reasons(before, after))
                        self.assertEqual([], rules.weakened_rules(rules.view_of_policy_profile(before), rules.view_of_policy_profile(after), where="profile p"))
                        self.assertEqual(["No rule changed (only the version label)."], describe_change(POLICIES, {"profiles": {"p": before}}, {"profiles": {"p": after}}))

    def test_a_removed_earlier_spelled_requirement_is_a_weakening_however_it_is_removed(self) -> None:
        for flag in ("require_model_review",):
            for label, after in {"gone": {}, "neutral off": {flag: False}, "earlier off": {NEUTRAL[flag]: False}, "both off": respell({flag: False}, "both")}.items():
                with self.subTest(flag=flag, after=label):
                    found = rules.weakened_rules(rules.view_of_policy_profile({NEUTRAL[flag]: True}), rules.view_of_policy_profile(after), where="profile p")
                    self.assertEqual([("requirement_off", flag)], [(item["kind"], item["rule"]) for item in found])
                    entry = rules.weakened_rules(rules.view_of_operating_profile({"requirements": {NEUTRAL[flag]: True}}), rules.view_of_operating_profile({"requirements": after}), where="o")
                    self.assertEqual([("requirement_off", flag)], [(item["kind"], item["rule"]) for item in entry])

    def test_a_change_of_value_across_a_rename_is_described_with_the_neutral_name(self) -> None:
        lines = describe_change(POLICIES, {"profiles": {"p": {"codex_can_push": False}}}, {"profiles": {"p": {"assistant_can_push": True}}})
        self.assertEqual(["Profile p: assistant_can_push off → on."], lines)
        entry = describe_change(POLICIES, {"operating_profiles": {"o-v1": {"permissions": {"codex_can_push": False}}}}, {"operating_profiles": {"o-v1": {"permissions": {"assistant_can_push": True}}}})
        self.assertEqual(["Operating profile o-v1: permissions assistant_can_push: off → on."], entry)

    def test_the_operating_loop_still_sees_an_earlier_spelled_withhold(self) -> None:
        def operating(permissions: dict) -> dict:
            return {"operating_profiles": {"o-v1": {"permissions": permissions}}}
        withheld = ["the operating profile o-v1 no longer withholds assistant_can_push"]
        for before_style in ("earlier", "neutral", "both"):
            before = operating(respell({"assistant_can_push": False}, before_style))
            for label, after, expected in (("removed", {}, withheld), ("granted, neutral", {"assistant_can_push": True}, withheld), ("granted, earlier", {"codex_can_push": True}, withheld),
                                           ("still withheld, neutral", {"assistant_can_push": False}, []), ("still withheld, earlier", {"codex_can_push": False}, []),
                                           ("still withheld, both", respell({"assistant_can_push": False}, "both"), [])):
                with self.subTest(before=before_style, after=label):
                    self.assertEqual(expected, rules.workstation_only_reasons(before, operating(after)))

    def test_effective_authority_reasons_name_the_neutral_flag(self) -> None:
        granted, withheld = policy_for({"codex_can_push": True}), policy_for({"codex_can_push": False})
        self.assertEqual(["the profile p grants assistant_can_push, which the current profile does not"], rules.effective_authority_reasons(withheld, granted))
        self.assertEqual([], [reason for reason in rules.effective_authority_reasons(granted, granted) if "assistant_can_push" in reason])


class OverlayTests(unittest.TestCase):
    """Essential test 6: an operating profile and a repository profile compose the same whichever spelling each uses."""

    COMBINATIONS = [(repository, operating) for repository in ("earlier", "neutral") for operating in ("earlier", "neutral")]

    def composed(self, repository: dict, entry: dict, repository_style: str, operating_style: str) -> EffectivePolicy:
        body = {**respell(repository, repository_style), "operating_profile": "o-v1"}
        catalog = {"o-v1": {"schema_version": "1.0", "profile_id": "o-v1", "version": "1",
                            **{section: respell(values, operating_style) for section, values in entry.items()}}}
        return policy_for(body, operating_profiles=catalog)

    def test_an_operating_permission_removes_a_repository_grant_and_never_adds_one(self) -> None:
        for repository_style, operating_style in self.COMBINATIONS:
            with self.subTest(repository=repository_style, operating=operating_style):
                removed = self.composed({"assistant_can_push": True}, {"permissions": {"assistant_can_push": False}}, repository_style, operating_style)
                self.assertFalse(removed.flags["assistant_can_push"])
                not_added = self.composed({}, {"permissions": {"assistant_can_push": True}}, repository_style, operating_style)
                self.assertFalse(not_added.flags["assistant_can_push"])
                kept = self.composed({"assistant_can_push": True}, {"permissions": {}}, repository_style, operating_style)
                self.assertTrue(kept.flags["assistant_can_push"])
                both_true = self.composed({"assistant_can_push": True}, {"permissions": {"assistant_can_push": True}}, repository_style, operating_style)
                self.assertTrue(both_true.flags["assistant_can_push"])

    def test_requirements_are_ored_across_layers_in_every_spelling_combination(self) -> None:
        for repository_style, operating_style in self.COMBINATIONS:
            with self.subTest(repository=repository_style, operating=operating_style):
                added = self.composed({}, {"requirements": {"require_model_review": True}}, repository_style, operating_style)
                self.assertTrue(added.flags["require_model_review"])
                self.assertTrue(added.model_review_required("LOW"))
                kept = self.composed({"require_model_review": True, "model_review_high": True}, {"requirements": {"require_model_review": False, "model_review_high": False}},
                                     repository_style, operating_style)
                self.assertTrue(kept.flags["require_model_review"] and kept.flags["model_review_high"], "an overlay cannot switch a requirement off")
                high = self.composed({}, {"requirements": {"model_review_high": True}}, repository_style, operating_style)
                self.assertEqual([False] * 4, [high.model_review_required(risk) for risk in RISKS], "the retired flag changes no review")

    def test_the_four_combinations_record_one_and_the_same_policy(self) -> None:
        digests = {self.composed({"assistant_can_push": True, "model_review_high": True}, {"permissions": {"assistant_can_push": False}, "requirements": {"require_model_review": True}},
                                 repository_style, operating_style).digest for repository_style, operating_style in self.COMBINATIONS}
        self.assertEqual(1, len(digests))

    def test_provenance_names_the_neutral_flag(self) -> None:
        explained = {item["rule"] for item in self.composed({"assistant_can_push": True}, {"permissions": {"assistant_can_push": False}}, "earlier", "earlier").explain()}
        self.assertIn("assistant_can_push", explained)
        self.assertEqual(set(), set(EARLIER) & explained)


class DocumentationTests(unittest.TestCase):
    def test_the_two_guides_use_the_neutral_names_and_name_no_vendor(self) -> None:
        for name in ("operating-profiles.md", "review-policy.md"):
            text = (ROOT / "docs" / name).read_text(encoding="utf-8")
            with self.subTest(name):
                self.assertNotIn("codex", text.lower())
                for earlier in EARLIER:
                    self.assertNotIn(earlier, text)
        guide = (ROOT / "docs" / "operating-profiles.md").read_text(encoding="utf-8")
        for neutral in NEUTRAL:
            self.assertIn(f"`{neutral}`", guide)
        self.assertIn("earlier spelling", guide)
        self.assertIn("legacy_translation.py", guide)
        self.assertIn("refused", guide)


OPERATING_ID = "example-strict-v1"


class StoredDocumentTests(ChangeWorld):
    """The stored documents and the Admin page: conflicts are never stored, the spelling a document holds is the spelling an edit writes."""

    def respell_profile(self, name: str, style: str) -> None:
        policy_helpers.change_policies(self.db, lambda document: document["profiles"].__setitem__(name, respell(document["profiles"][name], style)))

    def add_operating(self, **sections) -> None:
        entry = {"schema_version": "1.0", "profile_id": OPERATING_ID, "version": "1", **sections}
        policy_helpers.change_policies(self.db, lambda document: document.setdefault("operating_profiles", {}).__setitem__(OPERATING_ID, entry))

    def profile(self, name: str) -> dict:
        return self.store.current(POLICIES).document["profiles"][name]

    def entry(self) -> dict:
        return self.store.current(POLICIES).document["operating_profiles"][OPERATING_ID]

    # ---- essential test 4: a conflict is refused before it is stored, in either layer
    def test_a_conflicting_document_is_refused_by_the_store_and_nothing_is_stored(self) -> None:
        before_heads, before_document = self.heads(), self.store.current(POLICIES).document
        for flag in NEUTRAL:
            for value in (True, False):
                def repository(document: dict, flag=flag, value=value) -> None:
                    document["profiles"]["personal_private"].update(disagreeing(flag, value))

                def operating(document: dict, flag=flag, value=value) -> None:
                    document.setdefault("operating_profiles", {})["bad-v1"] = {"schema_version": "1.0", "profile_id": "bad-v1", "version": "1", SECTION[flag]: disagreeing(flag, value)}
                for layer, edit in (("repository", repository), ("operating", operating)):
                    with self.subTest(layer=layer, flag=flag, earlier=value), self.assertRaises(PolicyInvalid) as caught:
                        policy_helpers.change_policies(self.db, edit)
                    self.assertIn(repr(flag), str(caught.exception))
                    self.assertIn(repr(NEUTRAL[flag]), str(caught.exception))
                    self.assertEqual(before_heads, self.heads(), "no new version was stored")
        self.assertEqual(before_document, self.store.current(POLICIES).document)

    def test_the_admin_page_refuses_to_change_a_profile_that_disagrees_with_itself_and_stores_nothing(self) -> None:
        policy_helpers.change_policies(self.db, lambda document: document["profiles"]["personal_private"].update(disagreeing("assistant_can_push")), strict=False)
        head = self.heads()
        for profile in ("personal_private", "orchestrator_core"):
            with self.subTest(profile=profile), self.assertRaises(PolicyChangeError) as caught:
                self.run_change("set_flag", profile, {"flag": "human_approval", "value": True})
            self.assertEqual(head, self.heads(), "nothing was stored")
            self.assertIn("'codex_can_push' and 'assistant_can_push'", str(caught.exception))
            self.assertIn("different values", str(caught.exception))

    def test_the_operating_layer_edit_refuses_a_disagreeing_entry_and_stores_nothing(self) -> None:
        self.add_operating(permissions={"assistant_can_push": False})
        policy_helpers.change_policies(self.db, lambda document: document["operating_profiles"][OPERATING_ID].__setitem__("permissions", disagreeing("assistant_can_push")), strict=False)
        head = self.heads()
        with self.assertRaises(PolicyChangeError) as caught:
            self.run_change("set_flag", OPERATING_ID, {"layer": "operating", "flag": "human_approval", "value": True})
        self.assertEqual(head, self.heads())
        self.assertIn("'codex_can_push' and 'assistant_can_push'", str(caught.exception))
        self.assertIn("different values", str(caught.exception))

    # ---- essential test 5: workstation-only, end to end
    def test_a_grant_named_in_either_spelling_is_blocked_for_the_admin_page_and_allowed_at_the_workstation(self) -> None:
        for style in ("neutral", "earlier"):
            if style == "earlier":
                self.respell_profile("personal_private", "earlier")
            for flag in ("assistant_can_push", "codex_can_push"):
                with self.subTest(stored=style, input=flag):
                    plan = self.admin.plan("set_flag", "personal_private", {"based_on": self.heads()[POLICIES], "flag": flag, "value": True}, via=VIA_ADMIN_PAGE)
                    self.assertEqual(["the profile personal_private grants assistant_can_push"], plan.reasons)
                    self.assertIn("workstation", plan.blocked.lower())
                    with self.assertRaises(PolicyChangeError):
                        self.run_change("set_flag", "personal_private", {"flag": flag, "value": True}, via=VIA_ADMIN_PAGE)
        self.assertFalse(any(value is True for key, value in self.profile("personal_private").items() if key in {"codex_can_push", "assistant_can_push"}))
        self.run_change("set_flag", "personal_private", {"flag": "codex_can_push", "value": True}, via=VIA_WORKSTATION)
        self.assertTrue(self.profile("personal_private")["codex_can_push"])

    def test_removing_an_earlier_spelled_requirement_is_listed_as_a_weakening_and_the_overview_shows_it_in_neutral_names(self) -> None:
        self.respell_profile("internal_reviewed", "earlier")
        self.assertTrue(self.profile("internal_reviewed")["require_codex_review"])
        overview = {item["id"]: item for item in self.admin.overview()["policies"]["profiles"]}["internal_reviewed"]
        self.assertTrue(overview["requirements"]["require_model_review"])
        self.assertEqual(set(), set(EARLIER) & (set(overview["requirements"]) | set(overview["permissions"])))
        plan = self.admin.plan("set_flag", "internal_reviewed", {"based_on": self.heads()[POLICIES], "flag": "require_model_review", "value": False}, via=VIA_ADMIN_PAGE)
        self.assertIsNone(plan.blocked, "loosening a requirement is an admin's to do, with the warning")
        self.assertIn(("requirement_off", "require_model_review", "profile internal_reviewed"), [(item["kind"], item["rule"], item["where"]) for item in plan.weakened])
        self.assertEqual(["Profile internal_reviewed: require_model_review on → off"], plan.lines)

    def test_the_overview_lists_the_neutral_flags_and_the_neutral_authority_flags(self) -> None:
        overview = self.admin.overview()
        flags = overview["flags"]
        self.assertTrue(set(NEUTRAL) - profiles.RETIRED_REQUIREMENT_FLAGS <= set(flags["requirements"]) | set(flags["permissions"]))
        self.assertNotIn("model_review_high", flags["requirements"])
        self.assertEqual(set(), set(EARLIER) & (set(flags["requirements"]) | set(flags["permissions"]) | set(flags["operating_permissions"])))
        self.assertIn("assistant_can_push", overview["workstation_only"]["authority_flags"])
        self.assertEqual(set(), set(EARLIER) & set(overview["workstation_only"]["authority_flags"]))

    def test_an_operating_profile_in_the_overview_is_shown_with_neutral_names(self) -> None:
        self.add_operating(requirements={"require_codex_review": True}, permissions={"codex_can_push": False})
        shown = {item["id"]: item for item in self.admin.overview()["policies"]["operating_profiles"]}[OPERATING_ID]
        self.assertEqual({"require_model_review": True}, shown["requirements"])
        self.assertEqual({"assistant_can_push": False}, shown["permissions"])

    # ---- essential test 7: set_flag writes the spelling the document already holds
    def test_a_profile_that_holds_only_the_earlier_spelling_keeps_it_whichever_spelling_is_sent(self) -> None:
        self.respell_profile("personal_private", "earlier")
        for sent, value in (("assistant_can_push", True), ("codex_can_push", False), ("assistant_can_push", True)):
            with self.subTest(sent=sent, value=value):
                done = self.run_change("set_flag", "personal_private", {"flag": sent, "value": value}, via=VIA_WORKSTATION)
                body = self.profile("personal_private")
                self.assertEqual(value, body["codex_can_push"])
                self.assertNotIn("assistant_can_push", body, "an earlier release can still read this document")
                self.assertEqual(f"Profile personal_private: assistant_can_push {'off' if value else 'on'} → {'on' if value else 'off'}", done["changes"][0])

    def test_a_profile_that_holds_neither_spelling_gets_the_neutral_one_whichever_spelling_is_sent(self) -> None:
        for sent in ("require_model_review", "require_codex_review"):
            self.run_change("set_flag", "orchestrator_core", {"flag": sent, "value": True})
            body = self.profile("orchestrator_core")
            with self.subTest(sent=sent):
                self.assertTrue(body["require_model_review"])
                self.assertNotIn("require_codex_review", body)
            policy_helpers.change_policies(self.db, lambda document: document["profiles"]["orchestrator_core"].pop("require_model_review"))

    def test_a_profile_that_holds_both_spellings_keeps_them_equal(self) -> None:
        self.respell_profile("personal_private", "both")
        self.run_change("set_flag", "personal_private", {"flag": "codex_can_push", "value": True}, via=VIA_WORKSTATION)
        body = self.profile("personal_private")
        self.assertEqual((True, True), (body["codex_can_push"], body["assistant_can_push"]))
        self.run_change("set_flag", "personal_private", {"flag": "assistant_can_push", "value": False}, via=VIA_WORKSTATION)
        body = self.profile("personal_private")
        self.assertEqual((False, False), (body["codex_can_push"], body["assistant_can_push"]))

    def test_setting_the_value_a_profile_already_holds_in_the_other_spelling_changes_nothing(self) -> None:
        self.respell_profile("personal_private", "earlier")          # codex_can_push is false
        plan = self.admin.plan("set_flag", "personal_private", {"based_on": self.heads()[POLICIES], "flag": "assistant_can_push", "value": False}, via=VIA_WORKSTATION)
        self.assertTrue(plan.unchanged)
        self.assertIn("Nothing would change", plan.blocked)

    def test_an_operating_profile_keeps_the_spelling_it_holds_in_each_section(self) -> None:
        self.add_operating(requirements={"require_codex_review": False}, permissions={"codex_can_push": False})
        self.run_change("set_flag", OPERATING_ID, {"layer": "operating", "flag": "require_model_review", "value": True})
        done =self.run_change("set_flag", OPERATING_ID, {"layer": "operating", "flag": "assistant_can_push", "value": True}, via=VIA_WORKSTATION)
        entry = self.entry()
        self.assertEqual({"require_codex_review": True}, entry["requirements"])
        self.assertEqual({"codex_can_push": True}, entry["permissions"])
        self.assertEqual(f"Operating profile {OPERATING_ID}: assistant_can_push off → on", done["changes"][0])
        self.assertEqual([], policies_problems(self.store.current(POLICIES).document))

    def test_an_edit_of_an_earlier_spelled_document_leaves_every_layer_digest_unchanged(self) -> None:
        self.respell_profile("internal_reviewed", "earlier")
        before = effective_policy_for(self.store.current(POLICIES).document, "internal_reviewed")
        self.run_change("set_flag", "internal_reviewed", {"flag": "require_secret_scan", "value": False})
        self.run_change("set_flag", "internal_reviewed", {"flag": "require_secret_scan", "value": True})
        after = effective_policy_for(self.store.current(POLICIES).document, "internal_reviewed")
        self.assertEqual(before.digest, after.digest)
        self.assertEqual(before.repository_profile_digest, after.repository_profile_digest)


class CommandLineDisplayTests(IntentWorld):
    def test_policy_explain_shows_neutral_names_while_the_digest_stays_over_the_recorded_spelling(self) -> None:
        profile = self.controller.registry.get(REPOSITORY).policy_profile
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = main(["--root", str(self.root), "--json", "policy", "explain", "--repository", REPOSITORY])
        shown = json.loads(out.getvalue())
        self.assertEqual((0, profile), (code, shown["policy_profile"]))
        flags = shown["effective_policy"]["policy"]["flags"]
        self.assertTrue(set(NEUTRAL) <= set(flags))
        self.assertEqual(set(), set(EARLIER) & set(flags))
        self.assertEqual(set(), {rule for rule in (item["rule"] for item in shown["rules"]) if rule in EARLIER})
        recorded = effective_policy_for(self.controller.policy_body, profile)
        self.assertEqual(recorded.digest, shown["effective_policy_digest"])
        self.assertEqual(shown["effective_policy_digest"], payload_sha256(recorded.to_payload()))
        self.assertTrue(set(EARLIER) <= set(recorded.to_payload()["policy"]["flags"]), "what is recorded keeps the recorded spelling")
        self.assertEqual(hashlib.sha256(json.dumps(recorded.to_payload(), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest(), recorded.digest)


class SetFlagAbsentFlagTests(ChangeWorld):
    """FC-37.9 review S2: adding a flag a section holds under neither spelling writes the recorded spelling, unless the document already holds a neutral name of the three."""
    ABSENT_PROFILE = "orchestrator_core"

    def earlier_document(self) -> None:
        """Every profile and operating-profile entry in the earlier spelling, and the flags the tests add absent from the profile under test."""
        def edit(document: dict) -> None:
            document.update(respell_document(document, "earlier"))
            for flag in NEUTRAL:
                document["profiles"][self.ABSENT_PROFILE].pop(NEUTRAL[flag], None)
                document["profiles"][self.ABSENT_PROFILE].pop(flag, None)
            document.setdefault("operating_profiles", {})[OPERATING_ID] = {"schema_version": "1.0", "profile_id": OPERATING_ID, "version": "1", "requirements": {"human_approval": True}, "permissions": {"workers_can_push": False}}
        policy_helpers.change_policies(self.db, edit)
        self.assertFalse(legacy.document_holds_neutral_flag(self.store.current(POLICIES).document))

    def document(self) -> dict:
        return self.store.current(POLICIES).document

    def test_the_retired_flag_cannot_be_set_under_either_name_in_either_layer(self) -> None:
        self.earlier_document()
        for sent in ("model_review_high", "codex_high_review"):
            for layer, target in (("policy", self.ABSENT_PROFILE), ("operating", OPERATING_ID)):
                with self.subTest(sent=sent, layer=layer), self.assertRaisesRegex(PolicyChangeError, "was retired and does nothing"):
                    self.run_change("set_flag", target, {"layer": layer, "flag": sent, "value": True}, via=VIA_WORKSTATION)

    def test_an_earlier_spelled_document_gets_the_recorded_spelling_in_either_layer_whichever_spelling_is_sent(self) -> None:
        for flag in NEUTRAL:
            if flag in profiles.RETIRED_REQUIREMENT_FLAGS:
                continue
            for sent in (flag, NEUTRAL[flag]):
                for layer in ("policy", "operating"):
                    self.earlier_document()
                    target = self.ABSENT_PROFILE if layer == "policy" else OPERATING_ID
                    with self.subTest(flag=flag, sent=sent, layer=layer):
                        self.run_change("set_flag", target, {"layer": layer, "flag": sent, "value": True}, via=VIA_WORKSTATION)
                        document = self.document()
                        written = document["profiles"][target] if layer == "policy" else document["operating_profiles"][target][SECTION[flag]]
                        self.assertIs(True, written[NEUTRAL[flag]])
                        self.assertNotIn(flag, written)
                        self.assertFalse(legacy.document_holds_neutral_flag(document), "no neutral key anywhere: an older release still reads the document")
                        self.assertEqual([], policies_problems(document))
                    policy_helpers.change_policies(self.db, lambda document: self.earlier_cleanup(document, target, layer, flag))

    def earlier_cleanup(self, document: dict, target: str, layer: str, flag: str) -> None:
        section = document["profiles"][target] if layer == "policy" else document["operating_profiles"][target][SECTION[flag]]
        section.pop(NEUTRAL[flag], None)

    def test_a_document_that_holds_a_neutral_name_anywhere_gets_the_neutral_name(self) -> None:
        for where in ("another profile", "an operating profile's requirements", "an operating profile's permissions"):
            self.earlier_document()

            def edit(document: dict, where=where) -> None:
                if where == "another profile":
                    document["profiles"]["personal_private"]["model_review_high"] = True
                else:
                    section = "requirements" if "requirements" in where else "permissions"
                    document["operating_profiles"][OPERATING_ID].setdefault(section, {})["model_review_high" if section == "requirements" else "assistant_can_push"] = True
            policy_helpers.change_policies(self.db, edit)
            self.assertTrue(legacy.document_holds_neutral_flag(self.document()))
            for layer in ("policy", "operating"):
                target = self.ABSENT_PROFILE if layer == "policy" else OPERATING_ID
                for sent in ("require_model_review", "require_codex_review"):
                    with self.subTest(where=where, layer=layer, sent=sent):
                        self.run_change("set_flag", target, {"layer": layer, "flag": sent, "value": True}, via=VIA_WORKSTATION)
                        document = self.document()
                        written = document["profiles"][target] if layer == "policy" else document["operating_profiles"][target]["requirements"]
                        self.assertIs(True, written["require_model_review"])
                        self.assertNotIn("require_codex_review", written)
                        policy_helpers.change_policies(self.db, lambda doc, t=target, lay=layer: (doc["profiles"][t] if lay == "policy" else doc["operating_profiles"][t]["requirements"]).pop("require_model_review"))

    def test_the_helper_is_pure_and_keeps_the_old_only_and_both_behaviour(self) -> None:
        for flag in NEUTRAL:
            earlier = NEUTRAL[flag]
            for elsewhere in (False, True):
                with self.subTest(flag=flag, elsewhere=elsewhere):
                    self.assertEqual((earlier,), legacy.spellings_to_write({earlier: True}, flag, neutral_elsewhere=elsewhere))
                    self.assertEqual((earlier, flag), legacy.spellings_to_write({earlier: True, flag: True}, flag, neutral_elsewhere=elsewhere))
                    self.assertEqual((flag,), legacy.spellings_to_write({flag: True}, flag, neutral_elsewhere=elsewhere))
            self.assertEqual((earlier,), legacy.spellings_to_write({}, flag))
            self.assertEqual((flag,), legacy.spellings_to_write({}, flag, neutral_elsewhere=True))
        self.assertEqual(("human_approval",), legacy.spellings_to_write({}, "human_approval"))
        section = {"workers_can_push": False}
        legacy.spellings_to_write(section, "assistant_can_push")
        self.assertEqual({"workers_can_push": False}, section)


def conflicted_entry(value: bool) -> dict:
    """An operating profile that sets all three flags under both spellings with different values, plus one clean flag in each section."""
    return {"schema_version": "1.0", "profile_id": "bad-v1", "version": "1",
            "requirements": {"human_approval": True, **disagreeing("require_model_review", value), **disagreeing("model_review_high", value)},
            "permissions": {"workers_can_push": False, **disagreeing("assistant_can_push", value)}}


class FirstStartConflictTests(IntentWorld):
    """FC-37.9 review S1 and S4: a conflicted file is stored as it is on the first start (nothing widens, nothing is lost), named in the audit row, refused where it is used,
    and shown by the Admin overview as unusable with no value for the flag that disagrees."""

    def start(self, name: str, document: dict) -> Controller:
        root = Path(self.temp.name) / name
        shutil.copytree(self.root, root, ignore=shutil.ignore_patterns("state"))
        for found in root.rglob("controller.sqlite3*"):
            found.unlink()
        (root / "config" / "policies.json").write_text(json.dumps(document), encoding="utf-8")
        return Controller.from_root(root)

    def document_with(self, value: bool) -> dict:
        document = copy.deepcopy(SHIPPED)
        document.setdefault("operating_profiles", {})["bad-v1"] = conflicted_entry(value)
        document["operating_profiles"]["clean-v1"] = {"schema_version": "1.0", "profile_id": "clean-v1", "version": "1", "requirements": {"require_codex_review": True}, "permissions": {"codex_can_push": False}}
        document["profiles"]["uses-bad"] = {**document["profiles"]["personal_private"], "operating_profile": "bad-v1"}
        return document

    def test_a_conflicted_first_start_is_stored_audited_refused_in_use_and_shown_as_unusable(self) -> None:
        for value in (True, False):
            with self.subTest(earlier=value):
                document = self.document_with(value)
                controller = self.start(f"first-{value}", document)
                self.assertEqual(document, PolicyStore(controller.db).current(POLICIES).document, "stored exactly as it was")
                details = json.loads(controller.db.query("SELECT details_json FROM audit_events WHERE event_type='POLICY_VERSION_RECORDED' ORDER BY audit_id LIMIT 1")[0][0])
                problems = " ".join(details["problems"])
                for flag in NEUTRAL:
                    self.assertIn(repr(flag), problems)
                    self.assertIn(repr(NEUTRAL[flag]), problems)
                with self.assertRaisesRegex(OperatingPolicyRefusal, "different values"):
                    effective_policy_for(controller.policy_body, "uses-bad")
                shown = {item["id"]: item for item in PolicyAdmin(controller.db, groups=Groups(controller.db)).overview()["policies"]["operating_profiles"]}
                bad, clean = shown["bad-v1"], shown["clean-v1"]
                self.assertIs(False, bad["valid"])
                self.assertEqual(sorted(NEUTRAL), sorted(bad["conflicts"]))
                self.assertEqual({"human_approval": True}, bad["requirements"], "no value for a flag that disagrees with itself")
                self.assertEqual({"workers_can_push": False}, bad["permissions"])
                self.assertIs(True, clean["valid"])
                self.assertEqual([], clean["conflicts"])
                self.assertEqual(({"require_model_review": True}, {"assistant_can_push": False}), (clean["requirements"], clean["permissions"]))

    def test_describe_change_names_a_flag_that_disagrees_with_itself(self) -> None:
        """FC-37.9c: the conflict is named with both spellings' values, never shown as the neutral spelling's value alone, including when that value did not change."""
        for earlier in (True, False):
            with self.subTest(earlier=earlier):
                conflicted = disagreeing("assistant_can_push", earlier)          # earlier spelling `earlier`, neutral spelling `not earlier`
                was, now = ("on", "off") if earlier else ("off", "on")
                named = f"disagrees with itself (codex_can_push {was}, assistant_can_push {now})"
                unusable = " It cannot be used until one of codex_can_push and assistant_can_push is removed."
                self.assertEqual([f"Profile p: assistant_can_push not set → {named}.{unusable}"], describe_change(POLICIES, {"profiles": {"p": {}}}, {"profiles": {"p": conflicted}}))
                self.assertEqual([f"Profile p: assistant_can_push {named} → not set."], describe_change(POLICIES, {"profiles": {"p": conflicted}}, {"profiles": {"p": {}}}))
                self.assertEqual([f"Profile p: assistant_can_push {now} → {named}.{unusable}"],
                                 describe_change(POLICIES, {"profiles": {"p": {"assistant_can_push": not earlier}}}, {"profiles": {"p": conflicted}}), "the neutral value is unchanged, the conflict is still a change")
                self.assertEqual([f"Operating profile o: permissions assistant_can_push: {was} → {named}.{unusable}"],
                                 describe_change(POLICIES, {"operating_profiles": {"o": {"permissions": {"codex_can_push": earlier}}}}, {"operating_profiles": {"o": {"permissions": conflicted}}}))
                self.assertEqual([f"Operating profile o: permissions assistant_can_push: {named} → {now}."],
                                 describe_change(POLICIES, {"operating_profiles": {"o": {"permissions": conflicted}}}, {"operating_profiles": {"o": {"permissions": {"assistant_can_push": not earlier}}}}))
                self.assertEqual(["No rule changed (only the version label)."], describe_change(POLICIES, {"profiles": {"p": conflicted}}, {"profiles": {"p": dict(conflicted)}}))

if __name__ == "__main__":
    unittest.main()
