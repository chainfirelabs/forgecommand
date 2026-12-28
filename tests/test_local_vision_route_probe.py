"""FC-32.4 tester probes (adversarial).  A failing test is a finding; ``test_defect_*`` names a suspected defect.

Covers: acceptance 7 (no picture byte in any file the controller writes after a real planner call through the local adapter), routing (stale, expired, failed and lost
picture verdicts; a Fleet without the picture role), adapter picture handling (limits, size, digest, non-image bytes), the "local" rule for ``accepts_images``, the FC-32.3
allowlist gap (the question is still asked), the picture judge and its runner, the upgrade of stored job qualifications from suite 3, and the docs against the code.

No real model is called.  The fake endpoint binds a scratch loopback port and is stopped by a cleanup.  Nothing contacts a fixed port.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import re
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from forgecommand import capability_registry
from forgecommand import database as database_module
from forgecommand import qualification_run as run
from forgecommand import qualification_suite as suite
from forgecommand.config import ConfigurationError, MAX_ENDPOINT_PICTURES, InferenceEndpoint, Settings
from forgecommand.documents import MAX_PICTURE_BYTES, Documents
from forgecommand.job_qualification import QUALIFIED
from forgecommand.job_routes import NO_LOCAL_READER_WORDS, LocalPictureReaders
from forgecommand.qualification_gate import (
    NO_FRESH_EXACT_QUALIFICATION, QUALIFICATION_CONTROLLER_BUILD_MISMATCH, QUALIFICATION_KIND_BELOW_MINIMUM, RUNTIME_IDENTITY_MISMATCH, QualificationVerdict,
)
from forgecommand.structured_agents import LocalStructuredAdapter, PlannerRequest, StructuredAgentUnavailable
from tests import fast_fixtures
from tests.job_world import ControllerWorld, assign, declare_roles, local_connection, qualify, tool_connection, tool_routes
from tests.test_inference_network_policy import ACK
from tests.test_local_vision_route import PNG_A, PNG_B, FakeLocalEndpoint, block, digest, images_in, picture_entry
from tests.test_message_attachments_probe import ProbeWorld

REPO = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 10, 29, tzinfo=UTC)
NOW_TEXT = "2026-10-29T00:00:00+00:00"
PLAIN_TEXT = b"hello, this is a plain text note, not a picture\n"
PICTURE_NOTE = "picture too many to attach for this model"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def write_config(controller: Any, endpoint_fields: dict[str, Any] | None = None, top: dict[str, Any] | None = None) -> None:
    """Edit the controller configuration file and reload the settings.  A file the settings refuse is put back exactly as it was."""
    path = controller.settings.root / "config" / "controller.json"
    original = path.read_text(encoding="utf-8")
    body = json.loads(original)
    for endpoint in body["inference_endpoints"]["endpoints"]:
        if endpoint["endpoint_id"] == "local-large":
            endpoint.update(endpoint_fields or {})
            if (endpoint_fields or {}).get("accepts_images") is True:
                endpoint["model_roles"] = list(dict.fromkeys([*endpoint["model_roles"], "vision"]))
    body.update(top or {})
    path.write_text(json.dumps(body), encoding="utf-8")
    try:
        controller.settings = Settings.from_root(controller.settings.root)
    except Exception:
        path.write_text(original, encoding="utf-8")
        raise


def scratch_qualifier(passing: set[str], codes: dict[str, str]):
    """A Fleet judgement for the test: roles in ``passing`` are qualified, roles in ``codes`` fail with that reason code, every other role fails as not qualified."""
    def qualifier(connection, settings, *, role: str, **kwargs: Any) -> QualificationVerdict:
        if role in codes:
            return QualificationVerdict(False, codes[role])
        if role in passing:
            return QualificationVerdict(True, QUALIFIED, "q-" + role, "a" * 64)
        return QualificationVerdict(False, NO_FRESH_EXACT_QUALIFICATION)
    return qualifier


def texts(body: dict[str, Any]) -> str:
    """Every text part of the one user message, as the model reads it (JSON escapes are undone)."""
    content = body["messages"][0]["content"]
    if isinstance(content, str):
        return content
    return "\n".join(part["text"] for part in content if part["type"] == "text")


class PictureWorld(ControllerWorld, unittest.TestCase):
    """A controller whose local endpoint is flagged and points at a fake endpoint on a scratch loopback port, with planner and reviewer lists and the real job judgement."""

    def setUp(self) -> None:
        fast_fixtures.real_job_status(self)
        self.build_world()
        self.fake = FakeLocalEndpoint({"questions": ["Which file?"]})
        self.addCleanup(self.fake.stop)
        self.passing: set[str] = {"planner", "reviewer", "vision"}
        self.codes: dict[str, str] = {}
        self.routes = tool_routes(self.controller, self.tool_path, qualifier=scratch_qualifier(self.passing, self.codes))
        self.routes._clock = lambda: NOW
        declare_roles(self.controller, "local-large", "planner", "reviewer")
        assign(self.db, [local_connection("local-a", "local-large")], {"planner": ["local-a"], "reviewer": ["local-a"]})
        write_config(self.controller, {"accepts_images": True, "max_pictures": 2, "url": self.fake.url})

    def source(self) -> Any:
        documents = Documents(self.db, lambda: self.controller.settings)
        return lambda digest_text, size: documents.read_picture(digest_text, size)

    def planner_request(self, *pictures: tuple[str, bytes]) -> PlannerRequest:
        return PlannerRequest("example/forgecommand", "a" * 40, "Read the attachment", {"request_documents": block(*pictures)}, NOW_TEXT)

    def planner_adapter(self):
        entries = self.routes.entries("planner", image_source=self.source())
        self.assertEqual(1, len(entries))
        return entries[0].adapter


class PictureLeakProbe(PictureWorld):
    """Acceptance 7: a real planner call carrying a picture, then every file the controller wrote is searched for the picture bytes and their base64."""

    def test_no_picture_byte_reaches_any_file_the_controller_writes_after_a_real_planner_call(self) -> None:
        documents = Documents(self.db, lambda: self.controller.settings)
        uploaded = documents.upload("alice-probe", "shot.png", "image/png", PNG_A)
        base = base64.b64encode(PNG_A).decode("ascii")
        with self.assertLogs(level=logging.DEBUG) as logs:
            logging.getLogger("forgecommand.probe").debug("probe marker")
            outcome = self.routes.planner_router(image_source=self.source()).complete(self.planner_request(("shot.png", PNG_A)), risk_class="LOW")
        self.assertEqual(1, len(self.fake.bodies), "the planner call reached the fake endpoint exactly once")
        self.assertEqual(["data:image/png;base64," + base], images_in(self.fake.bodies[0]), "the picture really was sent as base64 data")
        store = Path(documents._file(uploaded["digest"])).resolve()
        self.assertEqual(PNG_A, store.read_bytes(), "control: the document store holds the picture, the one place it may be")
        hits: list[str] = []
        scanned = 0
        for directory, _dirs, files in os.walk(self.temp.name):
            for name in files:
                path = Path(directory, name).resolve()
                if path == store:
                    continue
                scanned += 1
                data = path.read_bytes()
                if PNG_A in data or base.encode("ascii") in data:
                    hits.append(str(path))
        self.assertGreater(scanned, 3, "the controller root, its database and its files were scanned")
        self.assertEqual([], hits, "no file the controller writes contains the picture or its base64")
        self.assertNotIn(base[:80], "\n".join(logs.output), "no log line carries the picture data")
        self.assertNotIn(base[:80], repr(outcome), "no route outcome or evidence carries the picture data")


class RoutingProbe(PictureWorld):
    def assert_text_only(self, why: str) -> None:
        self.assertFalse(self.planner_adapter().accepts_images, why)
        readers = self.routes.local_picture_readers()
        self.assertEqual((), readers.ids, why)
        self.assertEqual(NO_LOCAL_READER_WORDS, readers.reason, why)

    def test_a_stale_picture_verdict_is_text_only_and_the_cloud_question_is_still_asked(self) -> None:
        self.passing.discard("vision")
        self.codes["vision"] = RUNTIME_IDENTITY_MISMATCH
        self.assert_text_only("stale verdict")
        self.assertFalse(self.controller.job_routes().local_picture_readers().available,
                         "the controller's own judgement (no Fleet verdict) also refuses to call the endpoint a picture reader")

    def test_an_expired_or_failed_picture_verdict_is_text_only(self) -> None:
        for code in (NO_FRESH_EXACT_QUALIFICATION, QUALIFICATION_KIND_BELOW_MINIMUM, QUALIFICATION_CONTROLLER_BUILD_MISMATCH):
            with self.subTest(code=code):
                self.passing.discard("vision")
                self.codes["vision"] = code
                self.assert_text_only(code)
                self.codes.clear()
                self.passing.add("vision")

    def test_a_picture_pass_with_a_stale_planner_verdict_is_not_a_reader_and_nothing_is_sent(self) -> None:
        self.passing.discard("planner")
        self.codes["planner"] = QUALIFICATION_CONTROLLER_BUILD_MISMATCH
        readers = self.routes.local_picture_readers()
        self.assertEqual((), readers.ids, "the planner route is not usable, so it is not a picture reader")
        self.assertEqual(NO_LOCAL_READER_WORDS, readers.reason)
        try:
            self.routes.planner_router(image_source=self.source()).complete(self.planner_request(("shot.png", PNG_A)), risk_class="LOW")
        except Exception:  # noqa: BLE001 - the router may refuse with no route; either way nothing may reach the endpoint
            pass
        self.assertEqual([], self.fake.bodies, "the unusable planner route is never called")

    def test_losing_the_picture_pass_mid_session_sends_no_pictures_on_the_next_call(self) -> None:
        Documents(self.db, lambda: self.controller.settings).upload("alice-probe", "shot.png", "image/png", PNG_A)
        self.routes.planner_router(image_source=self.source()).complete(self.planner_request(("shot.png", PNG_A)), risk_class="LOW")
        self.assertEqual(1, len(images_in(self.fake.bodies[0])), "first call: the picture is sent")
        self.passing.discard("vision")
        self.codes["vision"] = RUNTIME_IDENTITY_MISMATCH
        self.routes.planner_router(image_source=self.source()).complete(self.planner_request(("shot.png", PNG_A)), risk_class="LOW")
        self.assertEqual([], images_in(self.fake.bodies[1]), "second call: text only, the picture is only named")
        self.assertIsInstance(self.fake.bodies[1]["messages"][0]["content"], str)

    def test_a_fleet_without_a_picture_verdict_is_text_only_by_the_real_judgement(self) -> None:
        """Suite 3 has no ``vision`` role.  With no suite-4 picture verdict, the controller's own judgement (not this test's) decides, and it says no."""
        self.assertFalse(suite.version_has_role("3", "vision"))
        self.assertFalse(self.controller.job_routes().reads_pictures(self.controller.settings.endpoint("local-large"), self.source()))


class PictureHandlingProbe(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeLocalEndpoint({"questions": ["Which file?"]})
        self.addCleanup(self.fake.stop)

    def adapter(self, source: Any, maximum: int = 2) -> LocalStructuredAdapter:
        return LocalStructuredAdapter(base_url=self.fake.url, model="served", timeout_seconds=10, image_source=source, max_pictures=maximum)

    def request(self, *entries: dict[str, Any]) -> PlannerRequest:
        return PlannerRequest("example/forgecommand", "a" * 40, "Read", {"request_documents": {"notice": "untrusted", "documents": list(entries)}}, NOW_TEXT)

    def test_four_pictures_with_a_limit_of_one_send_one_and_say_so_for_each_other(self) -> None:
        pictures = [("a.png", PNG_A), ("b.png", PNG_B), ("c.png", PNG_A), ("d.png", PNG_B)]
        store = {digest(data): data for _name, data in pictures}
        self.adapter(lambda d, s: store[d], maximum=1).complete(self.request(*[picture_entry(name, data) for name, data in pictures]))
        body = self.fake.bodies[0]
        self.assertEqual(1, len(images_in(body)))
        self.assertEqual(3, texts(body).count(PICTURE_NOTE))

    def test_defect_a_picture_over_four_megabytes_is_not_claimed_as_attached_when_it_is_not_sent(self) -> None:
        """planner_context marks an oversize picture by name only.  A request that still carries one as attached_as_picture is dropped here, and the model is told it is attached."""
        big = {"name": "huge.png", "media_type": "image/png", "size_bytes": MAX_PICTURE_BYTES + 1, "digest": "f" * 64, "attached_as_picture": True}
        calls: list[Any] = []
        self.adapter(lambda d, s: calls.append((d, s)) or b"", maximum=2).complete(self.request(big))
        body = self.fake.bodies[0]
        self.assertEqual([], calls, "the source is never asked for an oversize picture")
        self.assertEqual(0, texts(body).count('"attached_as_picture":true'), "the model is not told a picture is attached when none is sent")

    def test_a_picture_whose_bytes_do_not_match_its_size_refuses_the_whole_request(self) -> None:
        with self.assertRaisesRegex(StructuredAgentUnavailable, "does not match its digest"):
            self.adapter(lambda d, s: PNG_A + b"\x00").complete(self.request(picture_entry("a.png", PNG_A)))
        self.assertEqual([], self.fake.bodies)

    def test_a_picture_whose_declared_size_is_a_lie_refuses_the_whole_request(self) -> None:
        entry = {**picture_entry("a.png", PNG_A), "size_bytes": len(PNG_A) + 1}
        with self.assertRaisesRegex(StructuredAgentUnavailable, "does not match its digest"):
            self.adapter(lambda d, s: PNG_A).complete(self.request(entry))
        self.assertEqual([], self.fake.bodies)

    def test_defect_a_non_image_file_marked_as_a_picture_is_not_sent_as_image_data(self) -> None:
        """The production source refuses non-image media types (``read_picture``), but the adapter itself accepts any bytes and labels them image/webp."""
        entry = {**picture_entry("note.txt", PLAIN_TEXT), "media_type": "text/plain"}
        refused = False
        try:
            self.adapter(lambda d, s: PLAIN_TEXT).complete(self.request(entry))
        except StructuredAgentUnavailable:
            refused = True
        self.assertTrue(refused or images_in(self.fake.bodies[0]) == [], "a text file must not be sent to the model as image data")

    def test_a_planner_request_with_no_documents_is_plain_text(self) -> None:
        self.adapter(lambda d, s: PNG_A).complete(PlannerRequest("example/forgecommand", "a" * 40, "Read", {}, NOW_TEXT))
        self.assertIsInstance(self.fake.bodies[0]["messages"][0]["content"], str)


class LocalRuleProbe(PictureWorld):
    def test_a_flag_on_a_public_address_is_refused_in_plain_words(self) -> None:
        for url in ("http://93.184.216.34:8000", "http://8.8.8.8:8000"):
            with self.subTest(url=url), self.assertRaisesRegex(ConfigurationError, "sets accepts_images, but its address is not on this machine or a declared private network"):
                write_config(self.controller, {"accepts_images": True, "url": url})
        self.assertEqual(self.fake.url, self.controller.settings.endpoint("local-large").url, "the refused file was put back")

    def test_a_flag_on_an_undeclared_hostname_is_refused_with_no_policy(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "not on this machine or a declared private network"):
            write_config(self.controller, {"accepts_images": True, "url": "http://models.example.test:8000"})

    def test_a_flag_on_a_hostname_not_declared_under_a_policy_is_refused(self) -> None:
        policy = {"private_targets": ["10.42.0.0/16"], "allow_plain_http": True, "acknowledgement": ACK}
        with self.assertRaisesRegex(ConfigurationError, "not declared as a private target"):
            write_config(self.controller, {"accepts_images": True, "url": "http://models.example.test:8000"}, top={"inference_network_policy": policy})

    def test_a_flag_on_a_declared_private_target_and_a_declared_name_is_accepted(self) -> None:
        policy = {"private_targets": ["10.42.0.0/16", "models.example.svc"], "allow_plain_http": True, "acknowledgement": ACK, "insecure_network": True}
        write_config(self.controller, {"accepts_images": True, "url": "http://10.42.0.7:8000"}, top={"inference_network_policy": policy})
        self.assertTrue(self.controller.settings.endpoint("local-large").accepts_images)
        write_config(self.controller, {"accepts_images": True, "url": "http://models.example.svc:8000"}, top={"inference_network_policy": policy})
        self.assertEqual("http://models.example.svc:8000", self.controller.settings.endpoint("local-large").url)


class AllowlistGapProbe(ProbeWorld):
    """FC-32.3 gap: an allowlisted kind marked local, accepting images, with no usable non-cloud planner connection must still ask the cloud_analysis question."""

    KINDS = [{"kind": "kind-x", "profile_type": "assistant", "accepts_images": True, "offline_capable": False, "local": True}]

    def test_an_allowlisted_local_kind_without_a_planner_route_still_asks_the_question(self) -> None:
        with patch.object(capability_registry, "adapter_kinds", return_value=self.KINDS):
            self.assertFalse(self.service._local_image_reading(), "no usable planner route reads pictures")
            request_id, decision_id = self.held()
        self.assertTrue(request_id and decision_id, "the cloud_analysis question was asked")

    def test_the_registry_says_no_local_picture_reader_for_that_allowlist_flag(self) -> None:
        settings = SimpleNamespace(state="off", readable=True, skills=[], mcp_connections=[])
        with patch.object(capability_registry, "adapter_kinds", return_value=self.KINDS):
            shown = capability_registry.build(record=lambda: settings, loaded=lambda: SimpleNamespace(loaded={}), route_configured=lambda: False, can_read=None,
                                              show_kinds=True, local_readers=self.service._local_picture_readers)["image_analysis"]
        self.assertFalse(shown["local"]["available"])
        self.assertEqual(0, shown["local"]["count"])
        self.assertEqual(NO_LOCAL_READER_WORDS, shown["local"]["reason"])
        self.assertFalse(shown["available"])


class JudgeProbe(unittest.TestCase):
    def test_the_right_answers_pass(self) -> None:
        for reply in ("red 3", "Red 3.", "red, 3", "red 3 red"):
            with self.subTest(reply=reply):
                self.assertIsNone(suite.vision_failure(reply, "red", "3"))

    def test_a_wrong_colour_a_wrong_digit_both_or_neither_fail(self) -> None:
        for reply in ("blue 3", "red 4", "blue 4", "", "   ", "I cannot see a picture", "red", "3", "red 3 4", "red 3 blue", "red blue 3 4", "orange red 3",
                      "red and blue and green and yellow 3", "2 3 4 5 6 7 8 9 red"):
            with self.subTest(reply=reply):
                self.assertIsNotNone(suite.vision_failure(reply, "red", "3"))

    def test_defect_non_fixture_colour_words_do_not_count_as_listing_answers(self) -> None:
        """Acceptance 5: a reply must not pass by listing many answers.  Only the six fixture colours are counted; black, white and grey are not."""
        for reply in ("red 3 black white", "red, white, black or grey, 3"):
            with self.subTest(reply=reply):
                self.assertIsNotNone(suite.vision_failure(reply, "red", "3"), f"{reply!r} lists several answers and passes")

    def test_defect_a_long_hedged_reply_with_the_right_colour_and_digit_passes(self) -> None:
        """Acceptance 5: the judge does not bound the reply.  A long reply that mentions the right colour and digit once is judged a pass."""
        reply = "I can see a square, it is red, it is on white, the digit under it looks like a 3 to me, which is my answer"
        self.assertIsNotNone(suite.vision_failure(reply, "red", "3"), "a long hedged reply must not pass as the two-word answer")


class VisionRunnerProbe(unittest.TestCase):
    def run_case(self, status: int = 200, body: bytes | None = None, content: str = "red 3") -> tuple[dict[str, Any], list[Any]]:
        sent: list[Any] = []
        raw = body if body is not None else json.dumps({"choices": [{"message": {"content": content}}]}).encode("utf-8")

        def http(method: str, url: str, payload: Any, timeout: float) -> tuple[int, bytes]:
            sent.append(payload)
            return status, raw

        seams = SimpleNamespace(http=http, monotonic=lambda: 1.0, cancelled=lambda: False)
        pre = SimpleNamespace(endpoint=SimpleNamespace(url="http://127.0.0.1:9", served_model_id="served-model"))
        def picker(options):
            return "red" if "red" in options else "3"      # the fixture is always red 3
        with tempfile.TemporaryDirectory() as directory, patch.object(run, "_pick_vision", picker), patch.object(run, "check_cancel", lambda _seams: None):
            result = run.run_vision_case(pre, seams, Path(directory))
        return result, sent

    def test_a_wrong_colour_a_wrong_digit_and_extra_words_fail_in_the_runner(self) -> None:
        for content in ("blue 3", "red 4", "red 3 blue", ""):
            with self.subTest(content=content):
                self.assertEqual("FAIL", self.run_case(content=content)[0]["result"])

    def test_an_http_error_fails_and_names_the_status(self) -> None:
        for status in (500, 429, 404):
            with self.subTest(status=status):
                result, _sent = self.run_case(status=status, content="red 3")
                self.assertEqual("FAIL", result["result"])
                self.assertIn(f"HTTP {status}", result["reason"])

    def test_an_empty_or_unreadable_reply_fails(self) -> None:
        self.assertEqual("FAIL", self.run_case(body=b"")[0]["result"])
        self.assertEqual("FAIL", self.run_case(body=b"not json at all")[0]["result"])
        self.assertEqual("FAIL", self.run_case(body=json.dumps({"choices": []}).encode("utf-8"))[0]["result"])

    def test_the_right_answer_passes_and_the_evidence_holds_no_picture(self) -> None:
        result, sent = self.run_case(content="red 3")
        self.assertEqual("PASS", result["result"])
        self.assertEqual(1, len(images_in(sent[0])))
        self.assertNotIn("base64", json.dumps(result))


class UpgradeProbe(ControllerWorld, unittest.TestCase):
    def setUp(self) -> None:
        fast_fixtures.real_job_status(self)
        self.build_world()
        self.tool = tool_connection("tool-a", self.tool_path, kind="claude-code-cli", effort="high")
        self.routes = tool_routes(self.controller, self.tool_path)

    def record_at(self, version: str, job: str) -> None:
        with patch.object(suite, "SUITE_VERSION", version):
            qualify(self.routes, self.tool, job)

    def test_the_schema_is_current_and_a_suite_three_job_qualification_stays_usable_without_requalifying(self) -> None:
        self.assertGreaterEqual(database_module.CURRENT_SCHEMA_VERSION, 77)      # (planner, FC-33.2 merge: schema 78 adds task names; the point is suite-3 qualifications surviving an upgrade)
        jobs = ("planner", "reviewer", "approval_recommender")
        for job in jobs:
            self.record_at("3", job)
        rows = self.db.query("SELECT DISTINCT suite_version FROM job_qualifications WHERE connection_id='tool-a'")
        self.assertEqual(["3"], [row[0] for row in rows], "the stored rows are suite 3 (as an existing install holds them)")
        for job in jobs:
            with self.subTest(job=job):
                self.assertTrue(self.routes.status(self.tool, job).ok, "a suite-3 qualification is still valid on this release")

    def test_a_suite_two_job_qualification_is_not_valid(self) -> None:
        self.record_at("2", "planner")
        self.assertFalse(self.routes.status(self.tool, "planner").ok)

    def test_the_suite_three_note_is_plain_and_nothing_is_forced(self) -> None:
        note = suite.newer_suite_note("3")
        self.assertIsNotNone(note)
        self.assertIn("Nothing is forced", note)
        self.assertIsNone(suite.newer_suite_note("5"))


class DocsProbe(unittest.TestCase):
    VENDORS = re.compile(r"\b(claude|anthropic|qwen|llama|gemma|llava|gpt|openai|codex|ollama|mistral|sonnet|opus|haiku|terra|luna)\b", re.IGNORECASE)

    def test_the_defaults_in_the_docs_are_the_defaults_in_the_code(self) -> None:
        fields = InferenceEndpoint.__dataclass_fields__
        self.assertIs(False, fields["accepts_images"].default)
        self.assertEqual(1, fields["max_pictures"].default)
        self.assertEqual(4, MAX_ENDPOINT_PICTURES)
        adapters = (REPO / "docs/adapters.md").read_text(encoding="utf-8")
        self.assertIn("`accepts_images` (default false)", adapters)
        self.assertIn("`max_pictures` (1 to 4, default 1)", adapters)
        self.assertIn("4 MB", adapters)
        self.assertEqual(4 * 1024 * 1024, MAX_PICTURE_BYTES)

    def test_the_example_registry_shape_matches_what_the_registry_returns(self) -> None:
        text = (REPO / "docs/capabilities-deployment.md").read_text(encoding="utf-8")
        self.assertIn('"local": {"available": false, "count": 0, "ids": []', text)
        shown = capability_registry.build(record=lambda: SimpleNamespace(state="off", readable=True, skills=[], mcp_connections=[]),
                                          loaded=lambda: SimpleNamespace(loaded={}), route_configured=lambda: False, can_read=None,
                                          local_readers=lambda: LocalPictureReaders((), NO_LOCAL_READER_WORDS))["image_analysis"]["local"]
        self.assertEqual({"available", "count", "ids", "reason"}, set(shown))

    def test_the_added_documentation_lines_name_no_vendor_or_model(self) -> None:
        # (planner: compare with FC-32.4's starting commit, so the check still has the package's lines once they are committed)
        base = "826a17e"
        if subprocess.run(["git", "cat-file", "-e", base + "^{commit}"], cwd=REPO, capture_output=True).returncode != 0:
            self.skipTest("FC-32.4's starting commit is not in this checkout (no history), so the added lines cannot be listed")
        diff = subprocess.run(["git", "diff", "-U0", base, "--", "docs/adapters.md", "docs/capabilities-deployment.md", "docs/operations/README.md",
                               "docs/security-model/README.md"], cwd=REPO, capture_output=True, text=True, check=True).stdout
        added = [line for line in diff.splitlines() if line.startswith("+") and not line.startswith("+++")]
        self.assertTrue(added)
        self.assertEqual([], [line[:160] for line in added if self.VENDORS.search(line)])

    def test_the_security_model_states_the_local_route_rule(self) -> None:
        text = (REPO / "docs/security-model/README.md").read_text(encoding="utf-8")
        self.assertIn("accepts_images", text)
        self.assertIn("never written to a log, trace, activity entry or audit detail", text)


if __name__ == "__main__":
    unittest.main()
