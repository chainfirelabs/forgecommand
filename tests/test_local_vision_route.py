"""FC-32.4: an optional local vision route.

Configuration (`accepts_images`, `max_pictures`), the qualification picture case (role ``vision``, suite version 4), the local adapters' multi-part pictures (against a fake local
endpoint on a scratch loopback port, stopped afterwards), routing (flagged and qualified), the one helper for "local image reading", the capability registry, and that no picture
bytes reach a log or an audit row.  No real model is called and no fixed port is contacted.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import struct
import threading
import unittest
import zlib
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

from forgecommand import capability_registry
from forgecommand import qualification_suite as suite
from forgecommand.config import ConfigurationError, Settings
from forgecommand.connections import ConnectionInvalid, canonical_connection
from forgecommand.job_qualification import QUALIFIED
from forgecommand.job_routes import JobRoutes, LocalPictureReaders, NO_LOCAL_READER_WORDS
from forgecommand.qualification_gate import NO_FRESH_EXACT_QUALIFICATION, QualificationVerdict
from forgecommand.structured_agents import (
    Clarification, LocalReviewAdapter, LocalStructuredAdapter, PlannerRequest, ReviewRequest, StructuredAgentUnavailable, attached_pictures, image_message_content, limit_pictures,
)
from tests import fast_fixtures
from tests.job_world import ControllerWorld, assign, declare_roles, local_connection, tool_connection, tool_routes

PNG_A = suite.vision_picture("red", "3")
PNG_B = suite.vision_picture("blue", "4")
PNG_C = suite.vision_picture("green", "5")
NOW = datetime(2026, 10, 29, tzinfo=UTC)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def picture_entry(name: str, data: bytes) -> dict[str, Any]:
    return {"name": name, "media_type": "image/png", "size_bytes": len(data), "digest": digest(data), "attached_as_picture": True}


def block(*pictures: tuple[str, bytes]) -> dict[str, Any]:
    return {"notice": "untrusted", "documents": [picture_entry(name, data) for name, data in pictures]}


def source_of(*pictures: bytes):
    store = {digest(data): data for data in pictures}
    return lambda wanted, size: store[wanted]


class FakeLocalEndpoint:
    """A fake local model endpoint on a scratch loopback port: records every chat request body and answers with one canned reply."""

    def __init__(self, reply: dict[str, Any]) -> None:
        self.bodies: list[dict[str, Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
                outer.bodies.append(body)
                raw = json.dumps({"choices": [{"message": {"content": json.dumps(reply)}, "finish_reason": "stop"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *_args: Any) -> None:
                return None

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def images_in(body: dict[str, Any]) -> list[str]:
    content = body["messages"][0]["content"]
    if isinstance(content, str):
        return []
    return [part["image_url"]["url"] for part in content if part["type"] == "image_url"]


def decode_png(data: bytes) -> list[list[tuple[int, int, int]]]:
    """A tiny reader for the generated pictures (8-bit RGB, no filter, one IDAT)."""
    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    position, idat, width, height = 8, b"", 0, 0
    while position < len(data):
        length, kind = struct.unpack(">I4s", data[position:position + 8])
        body = data[position + 8:position + 8 + length]
        if kind == b"IHDR":
            width, height = struct.unpack(">II", body[:8])
        elif kind == b"IDAT":
            idat += body
        position += 12 + length
    raw = zlib.decompress(idat)
    rows = []
    for y in range(height):
        row = raw[y * (1 + width * 3):(y + 1) * (1 + width * 3)]
        assert row[0] == 0
        rows.append([tuple(row[1 + 3 * x:4 + 3 * x]) for x in range(width)])
    return rows


# ----------------------------------------------------------------------------------------------------------------------------------- configuration
class ConfigurationTests(ControllerWorld, unittest.TestCase):
    def setUp(self) -> None:
        fast_fixtures.real_job_status(self)
        self.build_world()

    def configure(self, **fields: Any):
        path = self.controller.settings.root / "config" / "controller.json"
        body = json.loads(path.read_text(encoding="utf-8"))
        for endpoint in body["inference_endpoints"]["endpoints"]:
            if endpoint["endpoint_id"] == "local-large":
                endpoint.update(fields)
        path.write_text(json.dumps(body), encoding="utf-8")
        return Settings.from_root(self.controller.settings.root).endpoint("local-large")

    def vision_roles(self) -> list[str]:
        return [*self.controller.settings.endpoint("local-large").model_roles, "vision"]

    def test_off_by_default_with_one_picture(self) -> None:
        endpoint = self.controller.settings.endpoint("local-large")
        self.assertEqual((False, 1), (endpoint.accepts_images, endpoint.max_pictures))

    def test_a_flagged_endpoint_with_the_vision_role_loads(self) -> None:
        endpoint = self.configure(accepts_images=True, max_pictures=3, model_roles=self.vision_roles())
        self.assertEqual((True, 3), (endpoint.accepts_images, endpoint.max_pictures))
        self.assertFalse(self.configure(accepts_images=False, model_roles=self.vision_roles()).accepts_images)

    def test_a_flag_that_is_not_a_boolean_is_refused_in_words(self) -> None:
        for value in ("yes", 1, 0, None, "true", [], {}):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigurationError, r"accepts_images must be true or false"):
                self.configure(accepts_images=value, model_roles=self.vision_roles())

    def test_max_pictures_outside_one_to_four_is_refused(self) -> None:
        for value in (0, 5, -1, True, "2", 1.5, None):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigurationError, r"max_pictures must be a whole number from 1 to 4"):
                self.configure(accepts_images=True, max_pictures=value, model_roles=self.vision_roles())
        for value in (1, 2, 3, 4):
            self.assertEqual(value, self.configure(accepts_images=True, max_pictures=value, model_roles=self.vision_roles()).max_pictures)

    def test_the_flag_needs_the_vision_role_so_the_picture_case_is_qualified(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, r'must also list "vision"'):
            self.configure(accepts_images=True)

    def test_the_flag_on_an_endpoint_that_is_not_local_is_refused_in_plain_words(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, r"sets accepts_images, but its address is not on this machine or a declared private network.*only ever sent to a local model"):
            self.configure(accepts_images=True, url="http://example.test:8000", model_roles=self.vision_roles())

    def test_a_cloud_connection_cannot_carry_the_flag(self) -> None:
        with self.assertRaisesRegex(ConnectionInvalid, "no field called 'accepts_images'"):
            canonical_connection({**tool_connection("tool-a", "/usr/bin/example", kind="claude-code-cli", effort="high"), "accepts_images": True})


# ------------------------------------------------------------------------------------------------------------------------------- the picture case
class SuiteTests(unittest.TestCase):
    def test_the_suite_is_version_five_and_still_runs_the_older_versions(self) -> None:
        self.assertEqual(("5", ("2", "3", "4", "5")), (suite.SUITE_VERSION, suite.SUPPORTED_SUITE_VERSIONS))
        self.assertTrue(suite.has_case("vision"))
        self.assertEqual([False, False, True, True], [suite.version_has_role(version, "vision") for version in ("2", "3", "4", "5")])
        self.assertTrue(all(suite.version_has_role("3", role) for role in suite.JOB_ROLES))
        self.assertIn("picture-reading", suite.newer_suite_note("3"))
        self.assertEqual([{"capability_id": "e", "role": "vision", "suite_id": suite.SUITE_ID, "suite_version": "5"}], suite.required_suites("e", ["vision"]))

    def test_the_picture_is_generated_and_shows_the_colour_and_digit_it_was_made_with(self) -> None:
        rows = decode_png(suite.vision_picture("purple", "7"))
        self.assertEqual(suite.VISION_COLOURS["purple"], rows[40][60])
        self.assertEqual((255, 255, 255), rows[2][2])
        self.assertTrue(any(pixel == (0, 0, 0) for row in rows[86:] for pixel in row), "the digit is drawn in black under the square")
        self.assertEqual(suite.vision_picture("purple", "7"), suite.vision_picture("purple", "7"), "deterministic")
        self.assertNotEqual(suite.vision_picture("purple", "7"), suite.vision_picture("purple", "8"))
        with self.assertRaises(ValueError):
            suite.vision_picture("teal", "7")

    def test_the_controller_judges_the_reply_and_a_wrong_answer_fails(self) -> None:
        self.assertIsNone(suite.vision_failure("red 3", "red", "3"))
        self.assertIsNone(suite.vision_failure("Red, 3.", "red", "3"))
        for wrong, why in (("blue 3", "color"), ("red 4", "digit"), ("red blue 3", "color"), ("red 3 4", "digit"), ("", "color"), ("a coloured square", "color"), ("red", "digit")):
            with self.subTest(reply=wrong):
                self.assertIn(why, suite.vision_failure(wrong, "red", "3") or "")

    def test_a_role_without_the_flag_is_not_asked_and_a_picture_case_uses_no_repository_data(self) -> None:
        self.assertNotIn("repository", suite.VISION_PROMPT.lower())
        self.assertNotIn("calc", suite.VISION_PROMPT)


class RunVisionCaseTests(unittest.TestCase):
    """The runner's case, with the HTTP exchange faked at its seam."""

    def run_case(self, reply_for, status: int = 200, fixture=("red", "3")):
        import tempfile
        from pathlib import Path
        from forgecommand import qualification_run as run
        sent: list[dict[str, Any]] = []

        def http(method: str, url: str, body: Any, timeout: float) -> tuple[int, bytes]:
            sent.append(body)
            return status, json.dumps({"choices": [{"message": {"content": reply_for(*fixture)}}]}).encode("utf-8")

        seams = SimpleNamespace(http=http, monotonic=lambda: 1.0, cancelled=lambda: False)
        pre = SimpleNamespace(endpoint=SimpleNamespace(url="http://127.0.0.1:9", served_model_id="served-model"))
        original = run._pick_vision
        picks = iter(fixture)
        run._pick_vision = lambda options: next(picks)
        try:
            with tempfile.TemporaryDirectory() as directory:
                original_check = run.check_cancel
                run.check_cancel = lambda _seams: None
                try:
                    result = run.run_vision_case(pre, seams, Path(directory))
                    saved = (Path(directory) / "vision-response.json").read_text(encoding="utf-8")
                finally:
                    run.check_cancel = original_check
        finally:
            run._pick_vision = original
        return result, sent, saved

    def test_a_right_answer_passes_and_the_request_carries_the_picture_as_data(self) -> None:
        result, sent, saved = self.run_case(lambda colour, digit: f"{colour} {digit}")
        self.assertEqual(("PASS", "vision"), (result["result"], result["role"]))
        self.assertEqual(1, len(images_in(sent[0])))
        self.assertTrue(images_in(sent[0])[0].startswith("data:image/png;base64,"))
        self.assertNotIn("base64", json.dumps(result), "the picture is not in the evidence")
        self.assertNotIn("base64", saved)

    def test_a_wrong_answer_or_an_error_status_fails(self) -> None:
        self.assertEqual("FAIL", self.run_case(lambda colour, digit: f"blue {digit}")[0]["result"])
        self.assertEqual("FAIL", self.run_case(lambda colour, digit: f"{colour} {digit}", status=400)[0]["result"])
        self.assertIn("HTTP 400", self.run_case(lambda colour, digit: "", status=400)[0]["reason"])


# -------------------------------------------------------------------------------------------------------------------------------------- adapters
class AdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.planner_reply = {"questions": ["Which file?"]}
        self.endpoint = FakeLocalEndpoint(self.planner_reply)
        self.addCleanup(self.endpoint.stop)

    def planner_request(self, *pictures: tuple[str, bytes]) -> PlannerRequest:
        return PlannerRequest("example/repo", "a" * 40, "Read the attachment", {"request_documents": block(*pictures)}, "2026-10-29T00:00:00+00:00")

    def review_request(self, *pictures: tuple[str, bytes]) -> ReviewRequest:
        evidence = suite._review_evidence(suite.CLEAN_DIFF)
        return ReviewRequest("plan", "task", "attempt", "a" * 40, "b" * 40, "executor", {**evidence, "request_context": block(*pictures)})

    def planner(self, **kwargs: Any) -> LocalStructuredAdapter:
        return LocalStructuredAdapter(base_url=self.endpoint.url, model="served", timeout_seconds=10, **kwargs)

    def test_the_default_adapter_is_text_only_and_sends_no_picture_data(self) -> None:
        adapter = self.planner()
        self.assertFalse(adapter.accepts_images)
        self.assertIsInstance(adapter.complete(self.planner_request(("a.png", PNG_A))), Clarification)
        content = self.endpoint.bodies[0]["messages"][0]["content"]
        self.assertIsInstance(content, str)
        self.assertNotIn("base64", json.dumps(self.endpoint.bodies[0]))
        self.assertFalse(LocalReviewAdapter(base_url=self.endpoint.url, model="served").accepts_images)

    def test_a_picture_source_alone_or_a_zero_limit_is_not_enough(self) -> None:
        self.assertFalse(self.planner(image_source=source_of(PNG_A)).accepts_images)
        self.assertFalse(self.planner(max_pictures=2).accepts_images)
        self.assertFalse(self.planner(image_source=source_of(PNG_A), max_pictures=0).accepts_images)

    def test_the_planner_sends_the_pictures_as_base64_data_after_a_digest_check(self) -> None:
        adapter = self.planner(image_source=source_of(PNG_A, PNG_B), max_pictures=2)
        self.assertTrue(adapter.accepts_images)
        adapter.complete(self.planner_request(("a.png", PNG_A), ("b.png", PNG_B)))
        body = self.endpoint.bodies[0]
        self.assertEqual(["data:image/png;base64," + base64.b64encode(PNG_A).decode(), "data:image/png;base64," + base64.b64encode(PNG_B).decode()], images_in(body))
        text = [part for part in body["messages"][0]["content"] if part["type"] == "text"][0]["text"]
        self.assertNotIn("base64", text, "the picture is not copied into the request text")
        self.assertIn(digest(PNG_A), text, "the request still names the picture by digest")

    def test_at_most_max_pictures_are_sent_and_the_rest_are_listed_by_name(self) -> None:
        adapter = self.planner(image_source=source_of(PNG_A, PNG_B, PNG_C), max_pictures=2)
        adapter.complete(self.planner_request(("a.png", PNG_A), ("b.png", PNG_B), ("c.png", PNG_C)))
        body = self.endpoint.bodies[0]
        self.assertEqual(2, len(images_in(body)))
        text = [part for part in body["messages"][0]["content"] if part["type"] == "text"][0]["text"]
        self.assertIn("picture too many to attach for this model", text)
        self.assertEqual(2, text.count('"attached_as_picture":true'))

    def test_a_picture_that_does_not_match_its_digest_refuses_the_whole_request_before_anything_is_sent(self) -> None:
        adapter = self.planner(image_source=lambda wanted, size: PNG_B, max_pictures=2)      # the source returns other bytes than the digest names
        with self.assertRaisesRegex(StructuredAgentUnavailable, "does not match its digest"):
            adapter.complete(self.planner_request(("a.png", PNG_A)))
        self.assertEqual([], self.endpoint.bodies)

    def test_a_request_without_pictures_is_plain_text_even_for_a_reading_adapter(self) -> None:
        self.planner(image_source=source_of(PNG_A), max_pictures=2).complete(self.planner_request())
        self.assertIsInstance(self.endpoint.bodies[0]["messages"][0]["content"], str)

    def test_the_reviewer_sends_pictures_under_the_same_conditions(self) -> None:
        self.endpoint.server.RequestHandlerClass  # (the canned reply is the planner's; use a review reply)
        endpoint = FakeLocalEndpoint({"decision": "PASS", "summary": "fine", "findings": [], "rework_instructions": []})
        self.addCleanup(endpoint.stop)
        adapter = LocalReviewAdapter(base_url=endpoint.url, model="served", timeout_seconds=10, image_source=source_of(PNG_A, PNG_B), max_pictures=1)
        self.assertTrue(adapter.accepts_images)
        adapter.review(self.review_request(("a.png", PNG_A), ("b.png", PNG_B)))
        self.assertEqual(["data:image/png;base64," + base64.b64encode(PNG_A).decode()], images_in(endpoint.bodies[0]))
        plain = LocalReviewAdapter(base_url=endpoint.url, model="served", timeout_seconds=10)
        plain.review(self.review_request(("a.png", PNG_A)))
        self.assertEqual([], images_in(endpoint.bodies[1]))
        self.assertIsInstance(endpoint.bodies[1]["messages"][0]["content"], str)

    def test_the_message_helper_and_the_limit_helper(self) -> None:
        self.assertEqual("text", image_message_content("text", []))
        self.assertEqual(["text", "image_url"], [part["type"] for part in image_message_content("text", [PNG_A])])
        self.assertEqual(2, len(attached_pictures(limit_pictures(block(("a", PNG_A), ("b", PNG_B), ("c", PNG_C)), 2))))
        self.assertEqual(0, len(attached_pictures(limit_pictures(block(("a", PNG_A)), 0))))
        self.assertIsNone(limit_pictures(None, 2))

    def test_no_picture_bytes_reach_a_log_while_a_request_is_made(self) -> None:
        adapter = self.planner(image_source=source_of(PNG_A), max_pictures=1)
        with self.assertLogs(level="DEBUG") as captured:
            logging.getLogger("forgecommand.test").debug("marker")
            adapter.complete(self.planner_request(("a.png", PNG_A)))
        joined = "\n".join(captured.output)
        self.assertNotIn(base64.b64encode(PNG_A).decode()[:60], joined)
        self.assertEqual(1, len(self.endpoint.bodies))


# ----------------------------------------------------------------------------------------------------------------------------- routing and the helper
class RoutingBase(ControllerWorld, unittest.TestCase):
    def setUp(self) -> None:
        fast_fixtures.real_job_status(self)
        self.build_world()
        self.local = local_connection("local-a", "local-large")
        self.tool = tool_connection("tool-a", self.tool_path, kind="claude-code-cli", effort="high")
        declare_roles(self.controller, "local-large", "planner", "reviewer")
        self.passing = {"planner", "reviewer", "vision"}
        self.asked: list[str] = []

        def qualifier(connection, settings, *, role: str, **kwargs: Any) -> QualificationVerdict:
            self.asked.append(role)
            if role in self.passing:
                return QualificationVerdict(True, QUALIFIED, "q-" + role, "a" * 64)
            return QualificationVerdict(False, NO_FRESH_EXACT_QUALIFICATION)

        self.qualifier = qualifier
        self.routes = self.new_routes()

    def new_routes(self) -> JobRoutes:
        routes = tool_routes(self.controller, self.tool_path, qualifier=self.qualifier)
        routes._clock = lambda: NOW
        return routes

    def flag(self, accepts: bool = True, maximum: int = 2) -> None:
        path = self.controller.settings.root / "config" / "controller.json"
        body = json.loads(path.read_text(encoding="utf-8"))
        for endpoint in body["inference_endpoints"]["endpoints"]:
            if endpoint["endpoint_id"] == "local-large":
                endpoint["accepts_images"], endpoint["max_pictures"] = accepts, maximum
                endpoint["model_roles"] = list(dict.fromkeys([*endpoint["model_roles"], "vision"]))
        path.write_text(json.dumps(body), encoding="utf-8")
        self.controller.settings = Settings.from_root(self.controller.settings.root)

    def adapters(self, job: str, source=None):
        return [entry.adapter for entry in self.routes.entries(job, image_source=source)]


class RoutingTests(RoutingBase):
    def setUp(self) -> None:
        super().setUp()
        assign(self.db, [self.local], {"planner": ["local-a"], "reviewer": ["local-a"]})

    def test_with_no_endpoint_flagged_nothing_reads_pictures_and_no_vision_verdict_is_read(self) -> None:
        for job in ("planner", "reviewer"):
            self.assertEqual([False], [adapter.accepts_images for adapter in self.adapters(job, source_of(PNG_A))])
        self.assertNotIn("vision", self.asked)
        self.assertEqual((), self.routes.local_picture_readers().ids)

    def test_a_flagged_endpoint_without_a_passing_picture_case_is_routed_text_only(self) -> None:
        self.flag()
        self.passing.discard("vision")
        for job in ("planner", "reviewer"):
            self.assertEqual([False], [adapter.accepts_images for adapter in self.adapters(job, source_of(PNG_A))])
        readers = self.routes.local_picture_readers()
        self.assertEqual(((), NO_LOCAL_READER_WORDS), (readers.ids, readers.reason))

    def test_a_flagged_and_qualified_endpoint_reads_pictures_with_its_limit(self) -> None:
        self.flag(maximum=3)
        planner, = self.adapters("planner", source_of(PNG_A))
        reviewer, = self.adapters("reviewer", source_of(PNG_A))
        self.assertEqual((True, 3, True, 3), (planner.accepts_images, planner.max_pictures, reviewer.accepts_images, reviewer.max_pictures))
        self.assertEqual(("local-large",), self.routes.local_picture_readers().ids)
        self.assertTrue(self.routes.local_picture_readers().available)

    def test_without_a_picture_source_a_route_cannot_read_pictures(self) -> None:
        self.flag()
        self.assertEqual([False], [adapter.accepts_images for adapter in self.adapters("planner", None)])

    def test_a_flagged_endpoint_that_is_not_qualified_for_the_planner_job_is_not_a_reader(self) -> None:
        self.flag()
        self.passing.discard("planner")
        self.assertEqual((), self.routes.local_picture_readers().ids)

    def test_a_flagged_endpoint_that_is_not_on_the_planner_list_is_not_a_reader(self) -> None:
        self.flag()
        assign(self.db, [self.local], {"reviewer": ["local-a"]})
        self.assertEqual((), self.routes.local_picture_readers().ids)

    def test_the_reviewer_reads_pictures_only_when_every_usable_route_can(self) -> None:
        self.flag()
        self.controller._job_routes = self.routes      # (the controller's own route builder, judged by this test's Fleet verdicts)
        other = local_connection("local-b", "local-large", label="second")
        assign(self.db, [self.local, other], {"planner": ["local-a"], "reviewer": ["local-a", "local-b"]})
        self.assertTrue(self.controller._reviewer_routes_read_images(False), "both routes are the same flagged, qualified endpoint")
        assign(self.db, [self.local, self.tool], {"planner": ["local-a"], "reviewer": ["local-a", "tool-a"]})
        self.assertFalse(self.controller._reviewer_routes_read_images(False), "a second route that cannot read pictures")
        self.assertTrue(self.controller._reviewer_routes_read_images(True), "the cloud route is not usable when the request is local only")
        self.passing.discard("vision")
        self.assertFalse(self.controller._reviewer_routes_read_images(True), "the picture case no longer passes")

    def test_an_allowlisted_local_kind_counts_only_as_a_usable_non_cloud_planner_route(self) -> None:
        """The FC-32.3 gap: the allowlist flag alone no longer says a route reads pictures."""
        self.assertEqual((), self.routes.local_picture_readers(["kind-x"]).ids, "no planner route of that kind")
        assign(self.db, [self.tool], {"planner": ["tool-a"]})
        self.assertEqual((), self.routes.local_picture_readers(["claude-code-cli"]).ids, "a tool route is a cloud route: the cloud question still applies")


class ReaderLimitTests(RoutingBase):
    def setUp(self) -> None:
        super().setUp()
        assign(self.db, [self.local], {"planner": ["local-a"], "reviewer": ["local-a"]})

    def test_the_helper_reports_the_largest_limit_of_the_readers(self) -> None:
        self.flag(maximum=3)
        readers = self.routes.local_picture_readers()
        self.assertEqual((("local-large",), 3), (readers.ids, readers.max_pictures))
        small = SimpleNamespace(cloud=False, adapter=SimpleNamespace(accepts_images=True, max_pictures=1), kind="local_model", connection={"endpoint_id": "e1"}, connection_id="c1", ready=None)
        large = SimpleNamespace(cloud=False, adapter=SimpleNamespace(accepts_images=True, max_pictures=4), kind="local_model", connection={"endpoint_id": "e2"}, connection_id="c2", ready=None)
        self.routes.entries = lambda job, image_source=None: [small, large]
        self.routes._ready = lambda job: (lambda entry: None)
        found = self.routes.local_picture_readers()
        self.assertEqual((("e1", "e2"), 4), (found.ids, found.max_pictures), "with several readers the largest limit counts")

    def test_a_request_is_readable_locally_only_when_every_picture_fits_the_limit(self) -> None:
        found = LocalPictureReaders(("local-large",), None, 2)
        self.assertEqual([True, True, True, False], [found.takes(count) for count in (None, 0, 2, 3)])
        self.assertFalse(LocalPictureReaders((), "none", 0).takes(0), "no reader: never")
        self.assertFalse(LocalPictureReaders((), "none", 0).takes(None))


class BindingTests(RoutingBase):
    """The picture verdict belongs to the endpoint's runtime identity (provider, served model, build, digests, resource profile) and, for a flagged endpoint, its address."""

    def manifest_endpoint(self) -> dict[str, Any]:
        configured = self.controller.settings.endpoint("local-large")
        identity = configured.environment_identity()
        return {"provider": identity["provider"], "model": configured.served_model_id, "build": identity["build"], "catalog_digest": identity["catalog_digest"],
                "config_digest": identity["config_digest"], "harness_digest": identity["harness_digest"], "resource_profile": identity["resource_profile"], "url": configured.url}

    def change(self, **fields: Any):
        path = self.controller.settings.root / "config" / "controller.json"
        body = json.loads(path.read_text(encoding="utf-8"))
        for endpoint in body["inference_endpoints"]["endpoints"]:
            if endpoint["endpoint_id"] == "local-large":
                endpoint.update(fields)
        path.write_text(json.dumps(body), encoding="utf-8")
        self.controller.settings = Settings.from_root(self.controller.settings.root)
        return self.controller.settings.endpoint("local-large")

    def test_a_flagged_endpoint_matches_its_manifest_until_its_model_or_address_changes(self) -> None:
        from forgecommand.qualification_gate import endpoint_identity_matches
        self.flag()
        entry = self.manifest_endpoint()
        self.assertTrue(endpoint_identity_matches(self.controller.settings.endpoint("local-large"), entry))
        self.assertTrue(endpoint_identity_matches(self.change(url=entry["url"] + "/"), entry), "a trailing slash is the same address")
        self.assertFalse(endpoint_identity_matches(self.change(url="http://127.0.0.1:9"), entry), "another address: the picture verdict is stale")
        self.change(url=entry["url"])
        self.assertFalse(endpoint_identity_matches(self.change(served_model_id="another-model", model_identity=self.controller.settings.endpoint("local-large").provider + "/another-model"), entry),
                         "another model: stale")

    def test_the_address_binds_only_an_endpoint_that_is_sent_pictures(self) -> None:
        from forgecommand.qualification_gate import endpoint_identity_matches
        entry = self.manifest_endpoint()
        self.assertTrue(endpoint_identity_matches(self.change(url="http://127.0.0.1:9"), entry), "an endpoint that takes no pictures keeps the identity it always had")


class RegistryTests(unittest.TestCase):
    def build(self, readers, show_kinds: bool = False) -> dict[str, Any]:
        settings = SimpleNamespace(state="off", readable=True, skills=[], mcp_connections=[])
        return capability_registry.build(record=lambda: settings, loaded=lambda: SimpleNamespace(loaded={}), route_configured=lambda: False, can_read=None, show_kinds=show_kinds,
                                         local_readers=readers)["image_analysis"]

    def test_the_registry_reports_the_readers_ids_to_administrators_and_counts_to_others(self) -> None:
        from forgecommand.job_routes import LocalPictureReaders
        found = LocalPictureReaders(("local-large",), None, 3)
        admin = self.build(lambda: found, show_kinds=True)
        self.assertEqual({"available": True, "count": 1, "ids": ["local-large"], "reason": None}, admin["local"])
        self.assertEqual((True, None), (admin["available"], admin["reason"]))
        other = self.build(lambda: found)
        self.assertEqual({"available": True, "count": 1, "ids": [], "reason": None}, other["local"])
        self.assertNotIn("local-large", json.dumps(other))

    def test_with_no_reader_the_reason_is_in_plain_words(self) -> None:
        from forgecommand.job_routes import LocalPictureReaders
        shown = self.build(lambda: LocalPictureReaders((), NO_LOCAL_READER_WORDS))
        self.assertEqual((False, 0, []), (shown["local"]["available"], shown["local"]["count"], shown["local"]["ids"]))
        self.assertEqual(NO_LOCAL_READER_WORDS.strip(), shown["local"]["reason"].strip())
        self.assertIn("accepts_images", shown["local"]["reason"])
        self.assertFalse(shown["available"])

    def test_without_route_knowledge_only_the_allowlist_flag_is_read_and_the_shape_is_the_same(self) -> None:
        self.assertEqual({"available": False, "count": 0, "ids": [], "reason": NO_LOCAL_READER_WORDS}, self.build(None)["local"])


# ----------------------------------------------------------------------------------------------------------------------------------- the lock
class LockTests(RoutingBase):
    def test_a_local_route_reads_pictures_under_the_air_gapped_lock_too(self) -> None:
        self.flag()
        assign(self.db, [self.local], {"planner": ["local-a"], "reviewer": ["local-a"]})
        self.turn_cloud(on=False, lock=True)
        from forgecommand.settings_store import SettingsStore
        self.assertTrue(SettingsStore(self.db).current().values["cloud.air_gapped_lock"])
        planner, = self.adapters("planner", source_of(PNG_A))
        self.assertTrue(planner.accepts_images)
        self.assertEqual(("local-large",), self.routes.local_picture_readers().ids)


if __name__ == "__main__":
    unittest.main()
