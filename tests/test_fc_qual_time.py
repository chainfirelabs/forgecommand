"""FC-QT-a: a Fleet manifest carries the four case time limits, ``fleet draft`` can set them, and a qualification run uses and records them.

The limits sit in ``activation_policy.health_policy.time_limits``.  An absent key means the defaults, so every stored manifest keeps its meaning and its digest.
"""
from __future__ import annotations

import contextlib
import copy
import io
import itertools
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from jsonschema import Draft202012Validator

from forgecommand import cli
from forgecommand import qualification_run as run
from forgecommand import qualification_suite as suite
from datetime import UTC, datetime

from forgecommand import operator_commands as oc
from forgecommand.environment_contracts import FleetManifest, QualificationRecord, effective_time_limits, payload_sha256, qualification_availability
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.test_environment_contracts import assistant_fleet_body, fleet_body, qualification_body
from tests.test_job_role_qualification import Exchange
from tests.test_qualification_run import ENDPOINT, RunWorld

DEFAULTS = {"completion_seconds": 120, "answer_case_seconds": 180, "job_case_seconds": 240, "worker_case_seconds": 900}
DRAFT = {"completion_seconds": 240, "answer_case_seconds": 360, "job_case_seconds": 480, "worker_case_seconds": 1800}   # FC-QT-ADMIN A1: what a new draft writes
DRAFT_DIGEST = "b4db1eac78b9ccbad3210aa82505f966827c09f9023d0fb691017ae504a59ed4"   # the canonical fixture Fleet with these limits (a live draft varies with its endpoint url)
CHOSEN = {"completion_seconds": 300, "answer_case_seconds": 310, "job_case_seconds": 320, "worker_case_seconds": 330}
ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = {"packaged": ROOT / "src/forgecommand/schemas/fleet-manifest-v1.schema.json", "root": ROOT / "schemas/fleet-manifest-v1.schema.json"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def with_limits(body: dict, limits) -> dict:
    body = copy.deepcopy(body)
    body["payload"]["activation_policy"]["health_policy"]["time_limits"] = limits
    body["payload_sha256"] = payload_sha256(body["payload"])
    return body


RECORD_SCHEMAS = {"packaged": ROOT / "src/forgecommand/schemas/qualification-record-v1.schema.json", "root": ROOT / "schemas/qualification-record-v1.schema.json"}


def record_with_limits(limits, manifest_digest=None) -> dict:
    body = qualification_body(manifest_digest)
    if limits is not None:
        body["payload"]["time_limits"] = limits
    body["payload_sha256"] = payload_sha256(body["payload"])
    return body


class RecordTests(unittest.TestCase):
    """FC-QT-b T2.3: a qualification record may say which limits its run used; old records stay valid; capacity does not judge them."""

    def test_a_record_with_or_without_limits_parses_and_a_bad_shape_is_refused(self) -> None:
        self.assertNotIn("time_limits", QualificationRecord.from_object(record_with_limits(None)).envelope.payload)
        self.assertEqual(CHOSEN, QualificationRecord.from_object(record_with_limits(CHOSEN)).envelope.payload["time_limits"])
        for bad in ({}, {**CHOSEN, "extra": 20}, {**CHOSEN, "completion_seconds": 9}, {**CHOSEN, "job_case_seconds": 86401}, {**CHOSEN, "answer_case_seconds": True}, "300"):
            with self.subTest(bad=bad), self.assertRaises(ConfigurationError):
                QualificationRecord.from_object(record_with_limits(bad))

    def test_both_record_schemas_agree_with_the_parser(self) -> None:
        # The root copy predates controller_build and agent_tool (not this slice's to repair), so it is compared on the time_limits rule, which must be identical.
        schemas = {name: json.loads(path.read_text()) for name, path in RECORD_SCHEMAS.items()}
        rules = {name: schema["properties"]["payload"]["properties"]["time_limits"] for name, schema in schemas.items()}
        self.assertEqual(rules["packaged"], rules["root"])
        validator = Draft202012Validator(schemas["packaged"])
        self.assertEqual([], list(validator.iter_errors(record_with_limits(None))))
        self.assertEqual([], list(validator.iter_errors(record_with_limits(CHOSEN))))
        for bad in ({**CHOSEN, "completion_seconds": 9}, {"completion_seconds": 300}, {**CHOSEN, "extra": 20}):
            self.assertTrue(list(validator.iter_errors(record_with_limits(bad))), bad)

    def test_a_record_made_under_other_limits_is_unavailable_because_its_manifest_digest_differs(self) -> None:
        """The limits live in the Fleet manifest, so a different limit is a different manifest digest; capacity judges that binding and never the limits themselves."""
        now = datetime(2026, 9, 24, 13, tzinfo=UTC)
        plain = FleetManifest.from_object(fleet_body())
        chosen = FleetManifest.from_object(with_limits(fleet_body(), CHOSEN))
        self.assertNotEqual(plain.digest, chosen.digest)
        made_under_chosen = QualificationRecord.from_object(record_with_limits(CHOSEN, chosen.digest))
        self.assertEqual("AVAILABLE", qualification_availability(made_under_chosen, chosen, [], now=now))
        self.assertEqual("UNAVAILABLE", qualification_availability(made_under_chosen, plain, [], now=now))
        made_under_plain = QualificationRecord.from_object(record_with_limits(DEFAULTS, plain.digest))
        self.assertEqual("AVAILABLE", qualification_availability(made_under_plain, plain, [], now=now))
        self.assertEqual("UNAVAILABLE", qualification_availability(made_under_plain, chosen, [], now=now))

    def test_a_record_whose_limits_differ_from_the_same_manifest_is_unavailable(self) -> None:
        """Same manifest, same digest: only the record's own ``time_limits`` differ from what the manifest means (T2.3)."""
        now = datetime(2026, 9, 24, 13, tzinfo=UTC)
        chosen = FleetManifest.from_object(with_limits(fleet_body(), CHOSEN))
        plain = FleetManifest.from_object(fleet_body())
        for manifest, same, other in ((chosen, CHOSEN, DEFAULTS), (plain, DEFAULTS, CHOSEN)):
            with self.subTest(manifest_limits=same):
                matching = QualificationRecord.from_object(record_with_limits(same, manifest.digest))
                differing = QualificationRecord.from_object(record_with_limits(other, manifest.digest))
                older = QualificationRecord.from_object(record_with_limits(None, manifest.digest))
                self.assertEqual("AVAILABLE", qualification_availability(matching, manifest, [], now=now))
                self.assertEqual("UNAVAILABLE", qualification_availability(differing, manifest, [], now=now))
                self.assertEqual("AVAILABLE", qualification_availability(older, manifest, [], now=now))


class DraftCommandTests(unittest.TestCase):
    def test_the_draft_command_takes_an_optional_flag_and_existing_callers_are_unchanged(self) -> None:
        plain = oc.fleet_draft_command("endpoint-one", "fleet-one", "profile-one")
        self.assertNotIn("seconds", plain)
        flagged = oc.fleet_draft_command("endpoint-one", "fleet-one", "profile-one", "--completion-seconds 240")
        self.assertEqual(plain.replace(" > fleet.json", " --completion-seconds 240 > fleet.json"), flagged)


class DefaultsTests(unittest.TestCase):
    def test_the_absent_key_means_the_defaults_and_they_live_in_the_suite(self) -> None:
        self.assertEqual(DEFAULTS, suite.DEFAULT_TIME_LIMITS)
        self.assertEqual((120.0, 180.0, 240.0, 900.0), (suite.COMPLETION_TIMEOUT_SECONDS, suite.ANSWER_CASE_TIMEOUT_SECONDS, suite.JOB_CASE_TIMEOUT_SECONDS, suite.WORKER_CASE_TIMEOUT_SECONDS))
        self.assertEqual((30.0, 5.0), (suite.HTTP_TIMEOUT_SECONDS, run.SERVER_QUICK_TIMEOUT_SECONDS))   # out of scope: unchanged
        manifest = FleetManifest.from_object(fleet_body())
        self.assertNotIn("time_limits", manifest.envelope.payload["activation_policy"]["health_policy"])
        self.assertEqual(DEFAULTS, effective_time_limits(manifest.envelope.payload["activation_policy"]["health_policy"]))

    def test_stored_manifests_keep_their_digests(self) -> None:
        self.assertEqual("2008adca62c5b268a9867ce05206a4e8850c949a50fd4f84f9509d2dd2097912", FleetManifest.from_object(fleet_body()).digest)
        self.assertEqual("45e091c32337fb0c80a333cdf5bdab227c2f5cf92d69f0f5decf3d1c6f30e8d8", FleetManifest.from_object(assistant_fleet_body()).digest)
        example = json.loads((ROOT / "src/forgecommand/contracts/v1/fleet-manifest.json").read_text())
        self.assertEqual("5ebcfb2c9734fd20850032d34c4eb4bc9017c985f91a65fa17ffa9398e79110c", FleetManifest.from_object(example).digest)


class ContractTests(unittest.TestCase):
    def test_a_stored_record_without_the_key_stays_valid_with_its_digest(self) -> None:
        """The 86400 widening changes no stored bytes: a record with no ``time_limits`` keeps this digest (the same one before A1)."""
        record = QualificationRecord.from_object(record_with_limits(None))
        self.assertEqual("b888ca7f18da451afc87b8d11e32f3c8fb5f01cd5b48faf55d0f8eb8eba94124", record.digest)
        self.assertEqual(86400, suite.TIME_LIMIT_MAX_SECONDS)
        self.assertEqual(10, suite.TIME_LIMIT_MIN_SECONDS)

    def test_all_four_limits_in_range_are_accepted_and_effective(self) -> None:
        manifest = FleetManifest.from_object(with_limits(fleet_body(), CHOSEN))
        self.assertEqual(CHOSEN, effective_time_limits(manifest.envelope.payload["activation_policy"]["health_policy"]))
        edge = {key: 10 for key in DEFAULTS}
        FleetManifest.from_object(with_limits(fleet_body(), edge))
        FleetManifest.from_object(with_limits(fleet_body(), {key: 86400 for key in DEFAULTS}))
        for key in DEFAULTS:
            with self.assertRaises(ConfigurationError):
                FleetManifest.from_object(with_limits(fleet_body(), {**DEFAULTS, key: 86401}))

    def bad_values(self) -> list[tuple[str, object]]:
        return [("below the range", {**DEFAULTS, "completion_seconds": 9}), ("above the range", {**DEFAULTS, "worker_case_seconds": 86401}),
                ("a bool", {**DEFAULTS, "answer_case_seconds": True}), ("a float", {**DEFAULTS, "job_case_seconds": 240.5}), ("a string", {**DEFAULTS, "job_case_seconds": "240"}),
                ("a missing key", {key: value for key, value in DEFAULTS.items() if key != "job_case_seconds"}), ("an unknown key", {**DEFAULTS, "http_seconds": 30}),
                ("not an object", [120, 180, 240, 900]), ("null", None)]

    def test_the_parser_refuses_each_bad_shape(self) -> None:
        for label, value in self.bad_values():
            with self.subTest(label), self.assertRaises(ConfigurationError):
                FleetManifest.from_object(with_limits(fleet_body(), value))

    def test_both_schemas_agree_with_the_parser(self) -> None:
        for name, path in SCHEMAS.items():
            validator = Draft202012Validator(json.loads(path.read_text()))
            self.assertEqual([], list(validator.iter_errors(fleet_body())), name)
            self.assertEqual([], list(validator.iter_errors(with_limits(fleet_body(), CHOSEN))), name)
            for label, value in self.bad_values():
                with self.subTest(schema=name, shape=label):
                    self.assertTrue(list(validator.iter_errors(with_limits(fleet_body(), value))))

    def test_an_assistant_fleet_takes_the_defaults_or_nothing(self) -> None:
        FleetManifest.from_object(assistant_fleet_body())
        FleetManifest.from_object(with_limits(assistant_fleet_body(), dict(DEFAULTS)))
        with self.assertRaisesRegex(ConfigurationError, "activation posture is not exact"):
            FleetManifest.from_object(with_limits(assistant_fleet_body(), CHOSEN))

    def test_a_non_assistant_fleet_may_choose_limits_without_touching_other_posture_rules(self) -> None:
        body = with_limits(fleet_body(), CHOSEN)
        body["payload"]["activation_policy"]["health_policy"]["max_latency_ms"] = 5
        body["payload_sha256"] = payload_sha256(body["payload"])
        FleetManifest.from_object(body)


class DraftTests(RunWorld):
    roles = ["implementation"]

    def cli(self, *arguments: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(["--root", str(self.root), "fleet", "draft", "--fleet-id", "fleet-one", "--deployment-profile-id", "profile-one", "--endpoint", ENDPOINT, *arguments])
        return status, out.getvalue(), err.getvalue()

    def test_a_draft_always_writes_the_draft_limits_explicitly(self) -> None:
        envelope = self.draft()
        health = envelope["payload"]["activation_policy"]["health_policy"]
        self.assertEqual({"oom_must_be_false": True, "max_restarts": 0, "max_latency_ms": 120000, "max_swap_delta_bytes": 268435456, "time_limits": DRAFT}, health)
        self.assertEqual(envelope["payload_sha256"], payload_sha256(envelope["payload"]))
        self.assertEqual(DRAFT_DIGEST, FleetManifest.from_object(with_limits(fleet_body(), DRAFT)).digest)
        self.assertEqual(envelope, self.draft(time_limits=dict(DRAFT)))
        self.assertEqual(DEFAULTS, {"completion_seconds": 120, "answer_case_seconds": 180, "job_case_seconds": 240, "worker_case_seconds": 900})   # absent key still means these
        self.assertEqual({"completion_seconds": 240, "answer_case_seconds": 360, "job_case_seconds": 480, "worker_case_seconds": 1800}, DRAFT)
        saying_defaults = self.draft(time_limits=dict(DEFAULTS))     # the old numbers are written out, not dropped
        self.assertEqual(DEFAULTS, saying_defaults["payload"]["activation_policy"]["health_policy"]["time_limits"])

    def test_the_command_line_flags_default_to_the_draft_limits(self) -> None:
        arguments = cli.build_parser().parse_args(["fleet", "draft", "--fleet-id", "f", "--deployment-profile-id", "p", "--endpoint", "e"])
        self.assertEqual(DRAFT, {key: getattr(arguments, key) for key in DEFAULTS})
        status, bare, _ = self.cli()
        status_again, flagged, _ = self.cli("--completion-seconds", "240", "--answer-case-seconds", "360", "--job-case-seconds", "480", "--worker-case-seconds", "1800")
        self.assertEqual((0, 0, bare), (status, status_again, flagged))
        self.assertEqual(DRAFT, json.loads(bare)["payload"]["activation_policy"]["health_policy"]["time_limits"])

    def test_a_non_default_flag_writes_all_four_limits_into_a_valid_manifest(self) -> None:
        status, out, _err = self.cli("--worker-case-seconds", "1900")
        self.assertEqual(0, status)
        envelope = json.loads(out)
        self.assertEqual({**DRAFT, "worker_case_seconds": 1900}, envelope["payload"]["activation_policy"]["health_policy"]["time_limits"])
        self.assertEqual(envelope["payload_sha256"], payload_sha256(envelope["payload"]))
        FleetManifest.from_object(envelope)

    def test_an_unusable_limit_is_refused_in_plain_words_naming_its_flag(self) -> None:
        for flag, value in (("--completion-seconds", "9"), ("--worker-case-seconds", "86401")):
            with self.subTest(flag):
                status, out, err = self.cli(flag, value)
                self.assertNotEqual(0, status)
                text = out + err
                self.assertIn(flag, text)
                self.assertIn("10 to 86400", text)
                self.assertNotIn("edit", text.lower())


class SeamTimeoutTests(RunWorld):
    """A run reads the limits once from the Fleet manifest and gives them to the waits; the seams show the numbers used."""

    roles = ["implementation"]

    def recording_http(self) -> tuple[list[tuple[str, float]], object]:
        calls: list[tuple[str, float]] = []

        def http(method, url, body, timeout):
            calls.append((method, timeout))
            return run.default_http(method, url, body, timeout)
        return calls, http

    def stored_without_limits(self) -> dict:
        """A Fleet as stored before drafts wrote limits: the draft with its ``time_limits`` key removed and the digest redone (absent means 120/180/240/900)."""
        envelope = self.draft()
        del envelope["payload"]["activation_policy"]["health_policy"]["time_limits"]
        envelope["payload_sha256"] = payload_sha256(envelope["payload"])
        return envelope

    def quick(self, limits: dict | None, **overrides) -> tuple[dict, list, list]:
        self.import_fleet(self.draft(time_limits=limits) if limits else self.stored_without_limits())
        calls, http = self.recording_http()
        events: list[dict] = []
        clock = itertools.count(0, 1000)    # every reading jumps past any limit: the agent wait ends at once, and its message names the limit
        status, summary = self.run_quick(request={"roles": ["implementation"]}, http=http, on_progress=events.append, monotonic=lambda: float(next(clock)),
                                         worker_seam=lambda controller, context: None, worker_timeout=run._DEFAULT_WORKER_WAIT, **overrides)
        self.assertIsInstance(status, int)
        return summary, calls, events

    def test_the_completion_wait_and_the_agent_wait_use_the_manifest_limits(self) -> None:
        summary, calls, events = self.quick(CHOSEN)
        self.assertIn(("GET", suite.HTTP_TIMEOUT_SECONDS), calls)
        self.assertIn(("POST", 300.0), calls)
        self.assertNotIn(("POST", suite.COMPLETION_TIMEOUT_SECONDS), calls)
        started = [event for event in events if event.get("event") == "role_started" and event.get("role") == "implementation"]
        self.assertEqual([330.0], [event["limit_seconds"] for event in started])
        evidence = self.evidence(summary)
        reasons = [case.get("reason", "") for case in evidence["cases"] if case["role"] == "implementation"]
        self.assertTrue(any("timed out after 330 s" in reason for reason in reasons), reasons)
        self.assertEqual(CHOSEN, evidence["time_limits"])
        self.assertTrue(any("within the 330 s time limit (`worker_case_seconds`)" in reason and "--worker-case-seconds 660" in reason for reason in reasons), reasons)

    def test_a_run_writes_the_limits_it_used_into_its_record(self) -> None:
        for limits, expected in ((CHOSEN, CHOSEN), (None, DRAFT)):
            with self.subTest(limits=limits):
                self.import_fleet(self.draft(time_limits=limits) if limits else self.draft())
                pre = run.preflight(self.request(), self.seams())
                body = run.record_body(pre, qualification_id="qualification-one", kind="QUICK", roles=["implementation"], observed=datetime(2026, 9, 24, 12, tzinfo=UTC), ttl_days=1,
                                       result="PASS", evidence_location="local:evidence", evidence_digest="a" * 64, telemetry={"oom": False, "restart_count": 0, "latency_ms": 1, "swap_delta_bytes": 0}, actor="operator-one")
                self.assertEqual(expected, QualificationRecord.from_object(body).envelope.payload["time_limits"])

    def test_a_manifest_without_limits_runs_on_the_defaults_and_the_evidence_says_so(self) -> None:
        summary, calls, events = self.quick(None)
        self.assertIn(("POST", 120.0), calls)
        started = [event for event in events if event.get("event") == "role_started" and event.get("role") == "implementation"]
        self.assertEqual([900.0], [event["limit_seconds"] for event in started])
        evidence = self.evidence(summary)
        self.assertEqual(DEFAULTS, evidence["time_limits"])
        self.assertIn("telemetry_bounds", evidence)

    def test_a_seam_that_sets_the_agent_wait_still_wins(self) -> None:
        self.import_fleet(self.draft(time_limits=CHOSEN))
        pre = run.preflight(self.request(), self.seams())
        self.assertEqual(CHOSEN, pre.time_limits)
        self.assertEqual(330.0, run._worker_limit(pre, run.Seams()))
        self.assertEqual(7.0, run._worker_limit(pre, run.Seams(worker_timeout=7.0)))

    def test_an_explicit_wait_equal_to_the_default_number_is_honoured(self) -> None:
        self.import_fleet(self.draft(time_limits=CHOSEN))
        pre = run.preflight(self.request(), self.seams())
        self.assertEqual(900.0, run._worker_limit(pre, run.Seams(worker_timeout=900.0)))
        self.assertEqual(330.0, run._worker_limit(pre, run.Seams()))

    def test_a_run_with_a_wait_override_records_it_in_the_evidence_and_the_record_keeps_the_fleets_limits(self) -> None:
        self.import_fleet(self.draft(time_limits=CHOSEN))
        clock = itertools.count(0, 1000)
        events: list[dict] = []
        status, summary = self.run_quick(request={"roles": ["implementation"]}, on_progress=events.append, monotonic=lambda: float(next(clock)),
                                         worker_seam=lambda controller, context: None, worker_timeout=600.0)
        self.assertIsInstance(status, int)
        started = [event for event in events if event.get("event") == "role_started" and event.get("role") == "implementation"]
        self.assertEqual([600.0], [event["limit_seconds"] for event in started])
        expected = {**CHOSEN, "worker_case_seconds": 600}
        self.assertEqual(expected, self.evidence(summary)["time_limits"])
        for item in summary["records"].values():   # the record states the Fleet's own limits: one that stated the override would be unavailable (FC-QT-R1 S5)
            if item is not None:
                stored = self.controller.contract_ledger.get_qualification(item["qualification_id"]).envelope.payload
                self.assertEqual(CHOSEN, stored["time_limits"])

    def test_a_run_with_no_manifest_keeps_the_defaults(self) -> None:
        pre = run.Preflight(None, None, None, {}, [], "", "", "")   # type: ignore[arg-type]  (the skill-fixture shape: no Fleet manifest)
        self.assertEqual(DEFAULTS, pre.time_limits)
        self.assertEqual(DEFAULTS, run._limits(SimpleNamespace()))


class HttpCaseTimeoutTests(unittest.TestCase):
    """The answer and job waits take the limits of the run's Fleet."""

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.run_dir = Path(self.directory.name)
        endpoint = SimpleNamespace(url="http://127.0.0.1:9/v1", served_model_id="served-model", model_identity="example/model", endpoint_id="local-endpoint")
        self.pre = SimpleNamespace(endpoint=endpoint, time_limits=dict(CHOSEN))

    def timeouts(self, case, *args) -> set[float]:
        exchange = Exchange(lambda body: json.dumps({"choices": [{"message": {"role": "assistant", "content": ""}, "finish_reason": "stop"}]}).encode())
        case(self.pre, run.Seams(http=exchange, monotonic=lambda: 0.0), self.run_dir, *args)
        self.assertTrue(exchange.sent)
        return {sent[3] for sent in exchange.sent}

    def test_the_answer_case_waits_the_answer_limit(self) -> None:
        self.assertEqual({310.0}, self.timeouts(run.run_answer_case))

    def test_each_job_role_waits_the_job_limit(self) -> None:
        for role in suite.JOB_ROLES:
            with self.subTest(role):
                self.assertEqual({320.0}, self.timeouts(run.run_job_role_case, role))

    def test_the_vision_case_waits_the_job_limit(self) -> None:
        self.assertEqual({320.0}, self.timeouts(run.run_vision_case))

    def test_a_stand_in_without_limits_gets_the_defaults(self) -> None:
        self.pre = SimpleNamespace(endpoint=self.pre.endpoint)
        self.assertEqual({180.0}, self.timeouts(run.run_answer_case))
        self.assertEqual({240.0}, self.timeouts(run.run_job_role_case, suite.JOB_ROLES[0]))


class OneDeadlinePerCaseTests(HttpCaseTimeoutTests):
    """QT S7: a case's limit is one wall-clock deadline; each later request in the case gets only the time that is left."""

    def spending(self, seconds_per_request: float, limits=None, content: str = "ok"):
        """An exchange whose every request uses ``seconds_per_request`` of a fake clock."""
        clock = [0.0]
        if limits:
            self.pre = SimpleNamespace(endpoint=self.pre.endpoint, time_limits=limits)
        ok = json.dumps({"choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": "stop"}]}).encode()

        def reply(body):
            clock[0] += seconds_per_request
            return ok
        return Exchange(reply), run.Seams(http=None, monotonic=lambda: clock[0])

    def test_the_second_answer_request_gets_only_the_time_left(self) -> None:
        exchange, seams = self.spending(100.0, {**DEFAULTS, "answer_case_seconds": 180})
        seams.http = exchange
        run.run_answer_case(self.pre, seams, self.run_dir)
        self.assertEqual([180.0, 80.0], [sent[3] for sent in exchange.sent])

    def test_an_answer_case_that_used_its_whole_limit_never_sends_the_second_request(self) -> None:
        exchange, seams = self.spending(180.0, {**DEFAULTS, "answer_case_seconds": 180})
        seams.http = exchange
        result = run.run_answer_case(self.pre, seams, self.run_dir)
        self.assertEqual(1, len(exchange.sent))
        self.assertEqual("FAIL", result["result"])
        self.assertIn("within the 180 s time limit (`answer_case_seconds`)", result["reason"])

    def test_later_job_requests_get_the_time_left_and_one_with_none_fails_the_case(self) -> None:
        # A well-formed reviewer reply, so the adapter goes on to its next request instead of stopping at the first bad reply.
        verdict = json.dumps({"decision": "PASS", "summary": "Fine.", "findings": [], "rework_instructions": []})
        limits = {**DEFAULTS, "job_case_seconds": 240}
        exchange, seams = self.spending(100.0, limits, content=verdict)
        seams.http = exchange
        run.run_job_role_case(self.pre, seams, self.run_dir, suite.REVIEWER_ROLE)
        self.assertEqual([240.0, 140.0], [sent[3] for sent in exchange.sent])
        exchange, seams = self.spending(240.0, limits, content=verdict)
        seams.http = exchange
        result = run.run_job_role_case(self.pre, seams, self.run_dir, suite.REVIEWER_ROLE)
        self.assertEqual(1, len(exchange.sent))
        self.assertEqual("FAIL", result["result"])
        self.assertIn("within the 240 s time limit (`job_case_seconds`)", result["reason"])


class TimeLimitWordsTests(RunWorld):
    """FC-QT-b T3: a case that ends on its time limit says so, names the limit and the draft flag; a refusal and a wrong answer keep their own words."""

    roles = ["implementation"]

    def failing_http(self, error: Exception):
        def http(method, url, body, timeout):
            if method == "POST":
                raise error
            return run.default_http(method, url, body, timeout)
        return http

    def completion_reason(self, error: Exception) -> str:
        self.import_fleet(self.draft(time_limits=CHOSEN))
        status, summary = self.run_quick(request={"roles": ["implementation"]}, http=self.failing_http(error), endpoint_wait_seconds=0.0, worker_seam=lambda controller, context: None)
        case = next(item for item in self.evidence(summary)["cases"] if item["id"] == "C2")
        return case["reason"]

    def test_the_completion_that_times_out_names_the_limit_its_key_and_the_next_draft(self) -> None:
        reason = self.completion_reason(TimeoutError("timed out"))
        self.assertIn("The model server did not finish the short test request within the 300 s time limit (`completion_seconds`).", reason)
        self.assertIn("this Fleet version sets it; a slower machine may need more", reason.replace("This", "this"))
        self.assertIn("--completion-seconds 600", reason)
        self.assertTrue(reason.split("Next: ", 1)[1].startswith("Admin, Models and tools, Change time limits: set completion to 600. Or draft"), reason)
        self.assertIn("forgecommand fleet draft", reason)
        self.assertIn("import it, qualify it, and activate it", reason)
        self.assertNotIn("edit", reason.lower())

    def test_a_refused_connection_keeps_its_own_words(self) -> None:
        reason = self.completion_reason(ConnectionRefusedError("refused"))
        self.assertIn("the model server did not answer for", reason)
        self.assertNotIn("time limit", reason)

    def test_the_limit_is_the_fleets_own_and_the_larger_value_stays_in_range(self) -> None:
        pre = SimpleNamespace(endpoint=SimpleNamespace(endpoint_id="local-endpoint"), time_limits={**DEFAULTS, "job_case_seconds": 50000})
        reason = run._time_limit_reason(pre, "job_case_seconds", "the planner test")
        self.assertIn("within the 50000 s time limit (`job_case_seconds`)", reason)
        self.assertIn("--job-case-seconds 86400", reason)
        self.assertIn("Change time limits: set job case to 86400.", reason)


class CaseTimeoutWordsTests(HttpCaseTimeoutTests):
    """The answer, vision and job cases tell a timeout from a wrong answer."""

    def timed_out(self, case, *args) -> str:
        def refuse(method, url, body, timeout):
            raise TimeoutError("timed out")
        return case(self.pre, run.Seams(http=refuse), self.run_dir, *args)["reason"]

    def test_each_case_names_its_own_limit_key_and_flag(self) -> None:
        for reason, key, flag, seconds in ((self.timed_out(run.run_answer_case), "answer_case_seconds", "--answer-case-seconds", 310),
                                            (self.timed_out(run.run_vision_case), "job_case_seconds", "--job-case-seconds", 320),
                                            (self.timed_out(run.run_job_role_case, suite.JOB_ROLES[0]), "job_case_seconds", "--job-case-seconds", 320)):
            with self.subTest(key=key, reason=reason):
                self.assertIn("The model server did not finish", reason)
                self.assertIn(f"within the {seconds} s time limit (`{key}`)", reason)
                self.assertIn(f"{flag} {seconds * 2}", reason)

    def test_a_refusal_in_a_case_is_not_called_a_time_limit(self) -> None:
        def refuse(method, url, body, timeout):
            raise ConnectionRefusedError("refused")
        for case, args in ((run.run_answer_case, ()), (run.run_vision_case, ()), (run.run_job_role_case, (suite.JOB_ROLES[0],))):
            with self.subTest(case=case.__name__):
                self.assertNotIn("time limit", case(self.pre, run.Seams(http=refuse), self.run_dir, *args)["reason"])


class EstimateTests(RunWorld):
    """FC-QT-c: one information-only ``estimate`` event after the first completion; it never changes a limit, verdict or record."""

    roles = ["implementation"]

    def pre_and_dir(self, usage: dict | None, passed: bool = True):
        self.import_fleet(self.draft(time_limits=CHOSEN))
        pre = run.preflight(self.request(), self.seams())
        directory = Path(self.temp.name) / "evidence"
        directory.mkdir(exist_ok=True)
        body = {"choices": [{"message": {"content": "x"}}], **({"usage": usage} if usage is not None else {})}
        (directory / "c2-response.json").write_text(json.dumps(body))
        return pre, directory, {"result": "PASS" if passed else "FAIL"}

    def emit(self, usage, latency_ms, passed=True) -> list[dict]:
        pre, directory, c2 = self.pre_and_dir(usage, passed)
        events: list[dict] = []
        run._estimate_event(pre, run.Seams(on_progress=events.append), directory, c2, latency_ms)
        return events

    def test_one_event_with_the_measured_seconds_the_factors_and_the_sum_of_the_effective_limits(self) -> None:
        (event,) = self.emit({"completion_tokens": 20}, 2000)
        self.assertEqual("estimate", event["event"])
        self.assertEqual(2.0, event["measured_seconds"])
        self.assertEqual(10.0, event["tokens_per_second"])
        self.assertEqual(2.0 * suite.ESTIMATE_FACTORS["worker"], event["expected_seconds"])   # the one implementation role uses the worker factor
        self.assertNotIn("at_most_seconds", event)   # the sum of the limits is not a bound on a whole run

    def test_tokens_per_second_only_when_the_response_reported_usage(self) -> None:
        for usage in (None, {}, {"completion_tokens": 0}, {"completion_tokens": "x"}, {"completion_tokens": True}):
            with self.subTest(usage=usage):
                (event,) = self.emit(usage, 1000)
                self.assertIsNone(event["tokens_per_second"])

    def test_no_event_when_the_measurement_is_missing_or_the_case_did_not_pass(self) -> None:
        for latency, passed in ((None, True), (0, True), (1000, False)):
            with self.subTest(latency=latency, passed=passed):
                self.assertEqual([], self.emit({"completion_tokens": 5}, latency, passed))

    def test_a_run_emits_exactly_one_estimate_and_the_verdict_and_cases_are_the_same_without_a_listener(self) -> None:
        self.import_fleet(self.draft())
        events: list[dict] = []
        status, summary = self.run_quick(request={"roles": ["implementation"]}, on_progress=events.append, worker_seam=lambda controller, context: None,
                                        monotonic=self.measurable_monotonic())
        self.assertEqual(1, len([event for event in events if event["event"] == "estimate"]))
        quiet_status, quiet = self.run_quick(request={"roles": ["implementation"]}, on_progress=None, worker_seam=lambda controller, context: None)
        self.assertEqual((status, summary["result"]), (quiet_status, quiet["result"]))
        self.assertEqual([(c["id"], c["result"]) for c in self.evidence(summary)["cases"]], [(c["id"], c["result"]) for c in self.evidence(quiet)["cases"]])
        self.assertEqual(self.evidence(summary)["time_limits"], self.evidence(quiet)["time_limits"])

    def test_the_terminal_line_is_plain_and_an_unknown_event_is_ignored_elsewhere(self) -> None:
        lines: list[str] = []
        handle = run.terminal_progress(lines.append)
        handle({"event": "estimate", "measured_seconds": 2.0, "tokens_per_second": 12.34, "expected_seconds": 80.0})
        handle({"event": "estimate", "measured_seconds": 2.0, "tokens_per_second": None, "expected_seconds": 80.0})
        self.assertEqual(["The short request took 2.0 s (12.3 output tokens per second). The remaining cases are expected to take about 80 s (a rough guess, not yet checked against real runs); each case stops at its own time limit.",
                          "The short request took 2.0 s. The remaining cases are expected to take about 80 s (a rough guess, not yet checked against real runs); each case stops at its own time limit."], lines)


class WizardWordsTests(unittest.TestCase):
    def test_the_wizard_says_each_request_has_a_limit_and_claims_no_whole_run_bound(self) -> None:
        source = (ROOT / "src/forgecommand/setup_wizard_steps.py").read_text()
        self.assertNotIn("takes a few minutes", source)
        self.assertEqual(3, source.count("takes several minutes (each test request stops at its time limit; the run states its estimate after the first request)"))
        self.assertNotIn("at most", source[source.find("built-in quick check"):source.find("built-in quick check") + 400])


if __name__ == "__main__":
    unittest.main()
