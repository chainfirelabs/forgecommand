"""FC-21.3 (D-061): the job contract document, the index and the code say the same thing.

``docs/contracts/job-contract-v1.md`` is normative; ``schemas/job-contract-v1.json`` is the machine-readable index that the fixture server, the contract suite and this test all read, so they cannot
drift.  Here the index is held to the code (the constants and the real validators), the document to the index (routes, intents and parameters, statuses, allowed moves, errors, limits), the guide
(``docs/jobs-api.md``) to the index too, every JSON example to the real validation and to the schemas, and the two copies of each schema file to each other.
"""
from __future__ import annotations

import json
import re
import unittest
from datetime import UTC, datetime
from pathlib import Path

import jsonschema

from forgecommand import documents, external_jobs, intents, service as service_module, work_plans
from forgecommand.intents import IntentInvalid
from tests import fast_fixtures
from tests.intent_world import IntentWorld
from tests.job_contract_suite import INDEX, JobContractSuite

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = (ROOT / "docs" / "contracts" / "job-contract-v1.md").read_text(encoding="utf-8")
GUIDE = (ROOT / "docs" / "jobs-api.md").read_text(encoding="utf-8")
SCHEMAS = ROOT / "schemas"
PACKAGED = ROOT / "src" / "forgecommand" / "schemas"
STATUS_SCHEMA = json.loads((SCHEMAS / "job-status-v1.schema.json").read_text(encoding="utf-8"))
RESULT_SCHEMA = json.loads((SCHEMAS / "job-result-v1.schema.json").read_text(encoding="utf-8"))
BLOCKS = [json.loads(text) for text in re.findall(r"```json\n(.*?)\n```", CONTRACT, re.S)]
FIXED_NOW = datetime(2026, 10, 20, 9, 0, 0, tzinfo=UTC)
STATUSES = [item["status"] for item in INDEX["statuses"]]
FINAL = {item["status"] for item in INDEX["statuses"] if item["final"]}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def section(text: str, number: int) -> str:
    """The text of ``## number. ...`` up to the next numbered section."""
    parts = re.split(r"^## (?=\d+\. )", text, flags=re.M)
    return next(part for part in parts if part.startswith(f"{number}. "))


def rows(text: str) -> list[list[str]]:
    """The cells of every table row in ``text`` (the header and the rule are skipped)."""
    found = []
    for line in text.splitlines():
        if line.startswith("|") and not re.fullmatch(r"\|[-| ]+\|", line):
            found.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    return found


def code(cell: str) -> list[str]:
    return re.findall(r"`([^`]+)`", cell)


# ================================================================================================ the index is the code
class IndexMatchesCodeTests(unittest.TestCase):
    def test_the_versions_statuses_and_routes_are_the_codes(self) -> None:
        self.assertEqual(list(external_jobs.SUPPORTED_CONTRACT_VERSIONS), INDEX["supported_contract_versions"])
        self.assertEqual(external_jobs.CONTRACT_VERSION, INDEX["contract_version"])
        self.assertEqual(external_jobs.SCHEMA_VERSION, INDEX["schema_version"])
        self.assertEqual(set(external_jobs.STATUSES), set(STATUSES))
        self.assertEqual(len(STATUSES), len(set(STATUSES)))
        self.assertEqual(set(external_jobs.FINAL), FINAL)
        by_id = {route["id"]: route for route in INDEX["routes"]}
        prefix = external_jobs.JOB_ROUTE_PREFIX
        self.assertEqual(f"/api/v1/{external_jobs.CONTRACT_ROUTE_PATH}", by_id["contract"]["path"])
        self.assertEqual(f"/api/v1/{prefix}/{{job_id}}", by_id["job"]["path"])
        self.assertEqual(f"/api/v1/{prefix}/{{job_id}}/result", by_id["result"]["path"])
        self.assertEqual("/api/v1/intents", by_id["intents"]["path"])
        self.assertEqual("/api/v1/documents", by_id["documents"]["path"])
        self.assertIsNone(external_jobs.JOB_ROUTE.fullmatch(external_jobs.CONTRACT_ROUTE_PATH))      # the contract path cannot be mistaken for a job
        self.assertEqual({"read", "job:submit"}, {route["scope"] for route in INDEX["routes"]})
        self.assertEqual(external_jobs.contract_document(), by_id["contract"]["response_example"])

    def test_the_transitions_cover_every_status_and_only_name_statuses(self) -> None:
        self.assertEqual(set(STATUSES), set(INDEX["transitions"]))
        for source, targets in INDEX["transitions"].items():
            self.assertTrue(set(targets) <= set(STATUSES) - {source}, source)
            if source in FINAL:
                self.assertEqual([], targets, source)
            else:
                self.assertTrue(targets, source)
        self.assertTrue(all("QUEUED" not in targets for targets in INDEX["transitions"].values()))      # (a job never goes back to QUEUED)

    def test_the_limits_are_the_codes(self) -> None:
        limits = INDEX["limits"]
        self.assertEqual(
            (intents.MAX_NETWORK_BODY_BYTES, intents.MAX_INTENT_LIFETIME_SECONDS, intents.MAX_FUTURE_SKEW_SECONDS, intents.ACTIONS_PER_MINUTE, work_plans.PLAN_LIFETIME_SECONDS),
            (limits["intent_body_bytes"], limits["envelope_lifetime_seconds"], limits["issued_at_future_seconds"], limits["writes_per_minute"], limits["plan_lifetime_seconds"]))
        self.assertEqual((external_jobs.MAX_OBJECTIVE, external_jobs.MAX_REASON), (limits["objective_max"], limits["reason_max"]))
        self.assertEqual((documents.MAX_DOCUMENT_BYTES, documents.MAX_PER_REQUEST, documents.MAX_REQUEST_BYTES, documents.MAX_NAME_CHARS),
                         (limits["document_bytes_max"], limits["documents_per_job_max"], limits["documents_bytes_per_job_max"], limits["document_name_max"]))
        self.assertEqual(documents.MAX_PER_REQUEST, limits["document_ids_max"])
        self.assertEqual((external_jobs.MAX_FILES, external_jobs.MAX_SUMMARY), (limits["result"]["files_changed_max"], limits["result"]["summary_max"]))
        self.assertEqual(128, limits["correlation_id_max"])
        self.assertEqual(128, limits["idempotency_key_max"])
        self.assertEqual(
            (service_module.REQUEST_SLOTS_PER_LISTENER, documents.UPLOADS_PER_WINDOW, documents.UPLOAD_WINDOW_SECONDS, documents.MAX_WAITING_DOCUMENTS, documents.MAX_WAITING_BYTES, documents.MAX_PERSON_BYTES,
             service_module.MAX_UPLOADS_AT_ONCE, service_module.MAX_UPLOADS_PER_PERSON, documents.UNATTACHED_SECONDS // 3600),
            (limits["concurrent_requests_per_listener"], limits["uploads_per_window"], limits["upload_window_seconds"], limits["waiting_documents_max"], limits["waiting_bytes_max"], limits["person_bytes_max"],
             limits["uploads_at_once"], limits["uploads_per_principal_at_once"], limits["unattached_document_hours"]))
        # every number of the index's limits is accounted for above or in the schema test below: none is left unchecked
        checked = {"intent_body_bytes", "envelope_lifetime_seconds", "issued_at_future_seconds", "writes_per_minute", "plan_lifetime_seconds", "objective_max", "reason_max", "document_bytes_max",
                   "documents_per_job_max", "documents_bytes_per_job_max", "document_name_max", "document_ids_max", "correlation_id_max", "idempotency_key_max", "concurrent_requests_per_listener",
                   "uploads_per_window", "upload_window_seconds", "waiting_documents_max", "waiting_bytes_max", "person_bytes_max", "uploads_at_once", "uploads_per_principal_at_once",
                   "unattached_document_hours", "job_tasks_max", "needs_max", "result",
                   "callback_url_bytes_max", "callback_attempts_max", "callback_needs_human_events_max", "callback_timestamp_tolerance_seconds", "callback_delivery_id_retention_hours"}
        self.assertEqual(checked, set(limits))
        from forgecommand import job_callbacks
        from tests.fixtures import job_callback_verify
        self.assertEqual((job_callbacks.MAX_URL_BYTES, job_callbacks.MAX_ATTEMPTS, job_callbacks.MAX_NEEDS_HUMAN, job_callback_verify.TOLERANCE_SECONDS, job_callback_verify.RETENTION_SECONDS // 3600),
                         (limits["callback_url_bytes_max"], limits["callback_attempts_max"], limits["callback_needs_human_events_max"], limits["callback_timestamp_tolerance_seconds"],
                          limits["callback_delivery_id_retention_hours"]))
        self.assertEqual(4, len(job_callbacks.RETRY_DELAYS) + 1)
        self.assertTrue(external_jobs.CORRELATION_ID.fullmatch("c" * 128) and not external_jobs.CORRELATION_ID.fullmatch("c" * 129))
        self.assertTrue(intents._KEY.fullmatch("k" * 128) and not intents._KEY.fullmatch("k" * 129))

    def test_the_result_limits_are_the_schemas(self) -> None:
        result = INDEX["limits"]["result"]
        properties = RESULT_SCHEMA["properties"]
        self.assertEqual(
            (result["files_changed_max"], result["checks_max"], result["decisions_max"], result["risks_max"], result["artifacts_max"], result["summary_max"]),
            tuple(properties[name]["maxItems"] for name in ("files_changed", "checks", "decisions", "risks", "artifacts")) + (properties["summary"]["maxLength"],))
        status = STATUS_SCHEMA["properties"]["job"]["properties"]
        self.assertEqual((INDEX["limits"]["job_tasks_max"], INDEX["limits"]["needs_max"]), (status["tasks"]["maxItems"], status["needs"]["maxItems"]))
        self.assertEqual(STATUSES_OF(RESULT_SCHEMA), set(STATUSES))
        self.assertEqual(STATUSES_OF(STATUS_SCHEMA), set(STATUSES))

    def test_the_schema_files_are_in_the_package_byte_for_byte(self) -> None:
        for name in ("job-contract-v1.json", "job-status-v1.schema.json", "job-result-v1.schema.json"):
            with self.subTest(name):
                self.assertEqual((SCHEMAS / name).read_bytes(), (PACKAGED / name).read_bytes())
        for route in INDEX["routes"]:
            if route["response_schema"]:
                self.assertTrue((SCHEMAS / f"{route['response_schema']}.schema.json").is_file(), route["id"])
        self.assertEqual({"job-status-v1", "job-result-v1"}, {route["response_schema"] for route in INDEX["routes"] if route["response_schema"]})

    def test_the_index_has_no_model_or_vendor_name(self) -> None:
        for name in ("job-contract-v1.json", "job-status-v1.schema.json"):
            text = (SCHEMAS / name).read_text(encoding="utf-8")
            self.assertIsNone(re.search(NEUTRALITY, text, re.I), name)


def external_jobs_callbacks():
    from forgecommand import job_callbacks
    return job_callbacks


def STATUSES_OF(schema: dict) -> set[str]:  # noqa: N802 - named after the value it stands for; callers use it by name
    node = schema["properties"]
    node = node["job"]["properties"] if "job" in node else node
    return set(node["status"]["enum"])


NEUTRALITY = r"\b(claude|anthropic|openai|gpt|codex|gemini|llama|opus|sonnet|haiku|qwen)\b"


class IndexMatchesValidationTests(IntentWorld):
    """The index's parameters are what the real validators accept and refuse, at the edge of every limit."""

    def setUp(self) -> None:
        super().setUp()
        self.service._now = lambda: FIXED_NOW

    def refused(self, intent: str, target: str, params: dict) -> bool:
        try:
            self.service.specs[intent].validate(target, params)
        except IntentInvalid:
            return True
        return False

    def good_submit(self, **over: object) -> dict:
        params = {"template_id": "pt-0123456789abcdef", "objective": "Tidy the docs", "risk": "LOW"}
        params.update(over)
        return {key: value for key, value in params.items() if value is not ...}

    def test_the_intent_types_targets_and_parameter_names_are_the_indexes(self) -> None:
        self.assertEqual({"job.submit", "job.cancel"}, set(INDEX["intents"]))
        for intent, spec in INDEX["intents"].items():
            self.assertEqual("job:submit", spec["scope"])
            self.assertEqual("job:submit", self.service.specs[intent].scope)
            self.assertFalse(self.service.specs[intent].human_only)
        submit = INDEX["intents"]["job.submit"]["params"]
        sample = {"template_id": "pt-0123456789abcdef", "objective": "x", "risk": "LOW", "correlation_id": "c1", "document_ids": ["doc-0123456789abcdef"], "contract_version": "1",
                  "callback_url": "https://receiver.example.test/hook"}
        self.assertEqual(set(sample), set(submit))
        for name in submit:                                                     # every named parameter is accepted, and nothing else is
            self.assertFalse(self.refused("job.submit", "new", self.good_submit(**{name: sample[name]})), name)
        self.assertTrue(self.refused("job.submit", "new", self.good_submit(unknown="x")))
        self.assertTrue(self.refused("job.cancel", "job-0123456789abcdef", {"unknown": "x"}))
        required = {name for name, rule in submit.items() if rule["required"]}
        for name in required:
            self.assertTrue(self.refused("job.submit", "new", self.good_submit(**{name: ...})), name)
        for name in set(submit) - required:
            self.assertFalse(self.refused("job.submit", "new", self.good_submit(**{name: ...})), name)

    def test_every_limit_of_a_parameter_is_the_validators(self) -> None:
        submit = INDEX["intents"]["job.submit"]["params"]
        cancel = INDEX["intents"]["job.cancel"]["params"]
        self.assertFalse(self.refused("job.submit", "new", self.good_submit(objective="o" * submit["objective"]["max_length"])))
        self.assertTrue(self.refused("job.submit", "new", self.good_submit(objective="o" * (submit["objective"]["max_length"] + 1))))
        self.assertTrue(self.refused("job.submit", "new", self.good_submit(objective="")))
        url_limit = submit["callback_url"]["max_length"]      # (addendum 1: bytes, not characters)
        self.assertEqual(external_jobs_callbacks().MAX_URL_BYTES, url_limit)
        self.assertFalse(self.refused("job.submit", "new", self.good_submit(callback_url="https://receiver.example.test/" + "a" * (url_limit - len("https://receiver.example.test/")))))
        self.assertTrue(self.refused("job.submit", "new", self.good_submit(callback_url="https://receiver.example.test/" + "a" * (url_limit - len("https://receiver.example.test/") + 1))))
        self.assertTrue(self.refused("job.submit", "new", self.good_submit(callback_url="/relative")))
        self.assertEqual(["LOW", "MEDIUM", "HIGH", "CRITICAL"], submit["risk"]["enum"])
        self.assertEqual(list(work_plans.RISKS), submit["risk"]["enum"])
        for risk in submit["risk"]["enum"]:
            self.assertFalse(self.refused("job.submit", "new", self.good_submit(risk=risk)))
        self.assertTrue(self.refused("job.submit", "new", self.good_submit(risk="low")))
        limit = submit["correlation_id"]["max_length"]
        self.assertFalse(self.refused("job.submit", "new", self.good_submit(correlation_id="c" * limit)))
        self.assertTrue(self.refused("job.submit", "new", self.good_submit(correlation_id="c" * (limit + 1))))
        self.assertTrue(self.refused("job.submit", "new", self.good_submit(correlation_id="no spaces")))
        many = submit["document_ids"]["max_items"]
        self.assertFalse(self.refused("job.submit", "new", self.good_submit(document_ids=[f"doc-{number:016x}" for number in range(many)])))
        self.assertTrue(self.refused("job.submit", "new", self.good_submit(document_ids=[f"doc-{number:016x}" for number in range(many + 1)])))
        self.assertTrue(self.refused("job.submit", "new", self.good_submit(document_ids=["doc-0123456789abcdef"] * 2)))
        self.assertFalse(self.refused("job.cancel", "job-0123456789abcdef", {"reason": "r" * cancel["reason"]["max_length"]}))
        self.assertTrue(self.refused("job.cancel", "job-0123456789abcdef", {"reason": "r" * (cancel["reason"]["max_length"] + 1)}))
        self.assertTrue(self.refused("job.cancel", "job-0123", {}))
        self.assertTrue(self.refused("job.submit", "job-0123456789abcdef", self.good_submit()))
        self.assertTrue(self.refused("job.submit", "new", self.good_submit(template_id="pt-123")))
        self.assertTrue(re.fullmatch(INDEX["intents"]["job.cancel"]["target"]["pattern"], "job-0123456789abcdef"))

    def test_the_contract_version_is_validated_first_and_only_for_the_values_the_index_lists(self) -> None:
        rule = INDEX["intents"]["job.submit"]["params"]["contract_version"]
        self.assertEqual((["1"], "1", False), (rule["enum"], rule["default"], rule["required"]))
        self.assertEqual(rule, INDEX["intents"]["job.cancel"]["params"]["contract_version"])
        for bad in ("2", "", "1.0", 1, None, ["1"], True):
            with self.subTest(contract_version=bad):
                self.assertTrue(self.refused("job.submit", "new", self.good_submit(contract_version=bad)))
                self.assertTrue(self.refused("job.cancel", "job-0123456789abcdef", {"contract_version": bad}))
                with self.assertRaises(IntentInvalid) as context:       # (the version is judged before anything else in the request)
                    self.service.specs["job.submit"].validate("wrong-target", {"contract_version": bad, "bogus": 1})
                self.assertIn("contract version", str(context.exception))
        for good in rule["enum"]:
            self.assertFalse(self.refused("job.submit", "new", self.good_submit(contract_version=good)))
            self.assertFalse(self.refused("job.cancel", "job-0123456789abcdef", {"contract_version": good}))

    def test_the_envelope_is_the_indexes(self) -> None:
        envelope = INDEX["envelope"]
        self.assertEqual(intents._ENVELOPE_KEYS, set(envelope))
        self.assertEqual(intents._REQUIRED_KEYS, {name for name, rule in envelope.items() if rule["required"]})
        self.assertEqual(intents.SCHEMA_VERSION, envelope["schema_version"]["const"])
        self.assertEqual(envelope["idempotency_key"]["pattern"], intents._KEY.pattern)
        self.assertEqual(envelope["precondition_digest"]["pattern"], intents._DIGEST.pattern)
        self.assertEqual(INDEX["limits"]["envelope_lifetime_seconds"], envelope["expires_at"]["max_lifetime_seconds"])
        self.assertEqual(INDEX["limits"]["issued_at_future_seconds"], envelope["issued_at"]["max_future_seconds"])
        self.assertEqual({"job.submit", "job.cancel"}, set(envelope["intent_type"]["enum"]))


# ================================================================================================ errata 1 is additive (FC-21.4)
ORIGINAL = ROOT / "tests" / "fixtures" / "job_contract_v1_original"      # the schemas and the index as published before errata 1 (frozen copies)


def widened(old: object, new: object, where: str = "$") -> list[str]:
    """Why ``new`` is not an additive change of ``old``: a property or a value that went away, a rule that tightened, or a new property that is required.  Empty when it only gained."""
    problems: list[str] = []
    if isinstance(old, dict) and isinstance(new, dict):
        for key, value in old.items():
            if key not in new:
                problems.append(f"{where}.{key}: removed")
            elif key == "properties":
                for name, rule in value.items():
                    problems.extend(widened(rule, new[key].get(name, {"missing": True}), f"{where}.{name}") if name in new[key] else [f"{where}.{name}: property removed"])
                added = set(new[key]) - set(value)
                problems.extend(f"{where}.{name}: a new property is required" for name in added if name in set(new.get("required", [])))
            elif key == "enum":
                problems.extend([f"{where}.enum: lost {sorted(set(map(str, value)) - set(map(str, new[key])))}"] if not set(map(str, value)) <= set(map(str, new[key])) else [])
            elif key == "required":
                problems.extend([f"{where}.required changed"] if set(value) != set(new[key]) else [])
            else:
                problems.extend(widened(value, new[key], f"{where}.{key}"))
    elif isinstance(old, list) and isinstance(new, list):
        problems.extend([f"{where}: list changed"] if old != new else [])
    elif old != new:
        problems.append(f"{where}: {old!r} became {new!r}")
    return problems


class ErrataAreAdditiveTests(unittest.TestCase):
    def test_the_schemas_only_gained_optional_properties_and_enumeration_values(self) -> None:
        for name, current in (("job-result-v1.schema.json", RESULT_SCHEMA), ("job-status-v1.schema.json", STATUS_SCHEMA)):
            with self.subTest(name):
                self.assertEqual([], widened(json.loads((ORIGINAL / name).read_text(encoding="utf-8")), current))

    def test_the_checker_itself_catches_what_a_breaking_change_would_do(self) -> None:
        old = json.loads((ORIGINAL / "job-result-v1.schema.json").read_text(encoding="utf-8"))
        required = json.loads(json.dumps(old))
        required["required"].append("producers")
        self.assertTrue(widened(old, required))
        removed = json.loads(json.dumps(old))
        del removed["properties"]["checks"]
        self.assertTrue(widened(old, removed))
        narrowed = json.loads(json.dumps(old))
        narrowed["properties"]["status"]["enum"].remove("UNKNOWN")
        self.assertTrue(widened(old, narrowed))
        tightened = json.loads(json.dumps(old))
        tightened["properties"]["summary"]["maxLength"] = 100
        self.assertTrue(widened(old, tightened))
        demanding = json.loads(json.dumps(old))
        demanding["properties"]["producers"] = {"type": "array"}
        demanding["required"].append("producers")
        self.assertTrue(widened(old, demanding))

    def test_the_index_kept_every_route_intent_status_error_and_limit_it_had(self) -> None:
        old = json.loads((ORIGINAL / "job-contract-v1.json").read_text(encoding="utf-8"))
        for key in ("schema_version", "contract", "contract_version", "supported_contract_versions", "document", "schemas", "authentication", "envelope", "statuses", "transitions", "errors"):
            self.assertEqual(old[key], INDEX[key], key)
        self.assertEqual(set(old["intents"]), set(INDEX["intents"]))
        for name, intent in old["intents"].items():      # (addendum 1 added one optional parameter to job.submit and nothing else: every rule the index had is as it was)
            self.assertEqual({key: value for key, value in intent.items() if key != "params"}, {key: value for key, value in INDEX["intents"][name].items() if key != "params"}, name)
            self.assertEqual(intent["params"], {key: value for key, value in INDEX["intents"][name]["params"].items() if key in intent["params"]}, name)
        self.assertEqual({"callback_url"}, set(INDEX["intents"]["job.submit"]["params"]) - set(old["intents"]["job.submit"]["params"]))
        self.assertFalse(INDEX["intents"]["job.submit"]["params"]["callback_url"]["required"])
        self.assertEqual(set(old["intents"]["job.cancel"]["params"]), set(INDEX["intents"]["job.cancel"]["params"]))
        for route in old["routes"]:
            new = next(item for item in INDEX["routes"] if item["id"] == route["id"])
            if route["id"] == "contract":      # (the contract read gained the additive `features`; what it had is as it was)
                self.assertEqual({key: value for key, value in route.items() if key != "response_example"}, {key: value for key, value in new.items() if key != "response_example"})
                self.assertEqual(route["response_example"], {key: value for key, value in new["response_example"].items() if key != "features"})
            else:
                self.assertEqual(route, new, route["id"])
        self.assertEqual({"files"}, {route["id"] for route in INDEX["routes"]} - {route["id"] for route in old["routes"]})
        for name, value in old["limits"].items():
            if name == "result":
                self.assertEqual(value, {key: INDEX["limits"]["result"][key] for key in value})
                self.assertEqual({"producers_max", "file_fetch_bytes_max", "file_hash_bytes_max"}, set(INDEX["limits"]["result"]) - set(value))
            else:
                self.assertEqual(value, INDEX["limits"][name], name)
        self.assertEqual({"errata", "features", "addenda"}, set(INDEX) - set(old))

    def test_an_answer_recorded_before_the_errata_still_validates(self) -> None:
        """A consumer that stored answers in the first published shape can read them back with the new schemas: nothing it relied on is required to be different."""
        old_result = {"schema_version": "1.0", "contract_version": "1", "job_id": "job-0123456789abcdef", "correlation_id": None, "status": "SUCCEEDED", "final": True, "summary": "The job finished.",
                      "files_changed": [{"path": "docs/guide.md", "change": "CHANGED"}], "files_truncated": False, "checks": [{"name": "python3 -m unittest discover -s tests", "outcome": "PASSED"}],
                      "decisions": [], "risks": [], "artifacts": [{"kind": "commit", "ref": "a" * 40, "sha256": None}, {"kind": "document", "ref": "doc-0123456789abcdef", "sha256": "b" * 64}], "preserved": None}
        jsonschema.validate(old_result, RESULT_SCHEMA)
        jsonschema.validate(old_result, json.loads((ORIGINAL / "job-result-v1.schema.json").read_text(encoding="utf-8")))
        old_job = {"schema_version": "1.0", "contract_version": "1", "job": {"job_id": "job-0123456789abcdef", "correlation_id": "c1", "template_id": "pt-0123456789abcdef", "template_version": 1,
                                                                             "target": {"kind": "repository", "id": "example-project"}, "risk": "LOW", "status": "RUNNING", "reason": None, "needs": [],
                                                                             "request_id": "rq-0123456789abcdef", "plan_id": "wp-0123456789abcdef", "tasks": [], "created_at": "2026-10-20T09:00:00+00:00",
                                                                             "updated_at": "2026-10-20T09:00:00+00:00", "document_ids": []}}
        jsonschema.validate(old_job, STATUS_SCHEMA)
        for example in BLOCKS:      # (and every example of the document is also valid against the schemas as they were before)
            if "final" in example and not {"producers", "started_at", "completed_at"} & set(example):
                jsonschema.validate(example, json.loads((ORIGINAL / "job-result-v1.schema.json").read_text(encoding="utf-8")))

    def test_the_new_result_fields_are_optional_and_neutral(self) -> None:
        for name in ("producers", "started_at", "completed_at"):
            self.assertNotIn(name, RESULT_SCHEMA["required"])
        for name in ("started_at", "completed_at"):
            self.assertNotIn(name, STATUS_SCHEMA["properties"]["job"]["required"])
        artifact = RESULT_SCHEMA["properties"]["artifacts"]["items"]
        self.assertEqual(["kind", "ref", "sha256"], artifact["required"])
        self.assertEqual({"commit", "document", "log", "file"}, set(artifact["properties"]["kind"]["enum"]))
        self.assertEqual({"file", "symlink", "submodule"}, set(artifact["properties"]["type"]["enum"]))
        self.assertEqual({"implementation", "documentation", "review", "planning"}, set(RESULT_SCHEMA["properties"]["producers"]["items"]["properties"]["role"]["enum"]))
        self.assertEqual(INDEX["limits"]["result"]["producers_max"], RESULT_SCHEMA["properties"]["producers"]["maxItems"])
        self.assertIsNone(re.search(NEUTRALITY, (SCHEMAS / "job-result-v1.schema.json").read_text(encoding="utf-8"), re.I))

    def test_the_code_and_the_index_agree_about_the_files_route_and_its_limits(self) -> None:
        from forgecommand import job_files
        by_id = {route["id"]: route for route in INDEX["routes"]}
        self.assertEqual(f"/api/v1/{external_jobs.JOB_ROUTE_PREFIX}/{{job_id}}{external_jobs.FILES_SUFFIX}", by_id["files"]["path"])
        self.assertEqual(["contract_version", *external_jobs.FILE_PARAMETERS], by_id["files"]["query"])
        self.assertEqual("read", by_id["files"]["scope"])
        self.assertEqual("job-0123456789abcdef", external_jobs.JOB_ROUTE.fullmatch(f"{external_jobs.JOB_ROUTE_PREFIX}/job-0123456789abcdef/files").group(1))
        self.assertEqual((job_files.MAX_FETCH_BYTES, job_files.MAX_HASH_BYTES, external_jobs.MAX_PRODUCERS),
                         (INDEX["limits"]["result"]["file_fetch_bytes_max"], INDEX["limits"]["result"]["file_hash_bytes_max"], INDEX["limits"]["result"]["producers_max"]))
        self.assertEqual(set(external_jobs.ROLES), set(RESULT_SCHEMA["properties"]["producers"]["items"]["properties"]["role"]["enum"]))
        self.assertEqual({"1"}, {item["id"] for item in INDEX["errata"]})
        self.assertEqual(["B1", "B2", "B3", "B4"], INDEX["errata"][0]["requests"])


# ================================================================================================ the document is the index
class DocumentStructureTests(unittest.TestCase):
    def test_the_document_has_its_fourteen_sections_in_order(self) -> None:
        self.assertEqual([str(number) for number in range(1, 15)], re.findall(r"^## (\d+)\. ", CONTRACT, re.M))
        titles = re.findall(r"^## \d+\. (.+)$", CONTRACT, re.M)
        for expected in ("Status of this document", "Scope", "Transport and authentication", "Version negotiation", "Intents", "Documents", "Reads", "The job state machine", "The result packet",
                         "Errors", "Idempotency, retries, timeouts and recovery", "Security considerations", "Conformance", "Change policy and version history"):
            self.assertIn(expected, titles)

    def test_every_route_of_the_index_is_named_with_its_method(self) -> None:
        for route in INDEX["routes"]:
            with self.subTest(route["id"]):
                self.assertIn(f"{route['method']} {route['path']}", CONTRACT)
                self.assertIn(f"{route['method']} {route['path']}", GUIDE if route["id"] != "contract" else GUIDE + CONTRACT)

    def test_the_rules_of_version_negotiation_and_the_conformance_words_are_stated(self) -> None:
        for phrase in ("MUST", "SHOULD", "MAY", "RFC 2119", "?contract_version=1", "params.contract_version", "unsupported_contract_version", "supported_contract_versions", "additive", "never resubmit",
                       "MUST NOT submit with a new key while the outcome is unknown"):
            self.assertIn(phrase.lower(), CONTRACT.lower(), phrase)
        for rule in ("V1", "V2", "V3", "V4", "V5", "V6", "V7", "I1", "I2", "I3", "I4", "I5", "I6", "I7", "I7a", "I8", "I9", "I10", "O1", "O2", "O3", "O4", "P1", "P2", "P3", "C1", "C2", "C3", "S1", "S2", "S3",
                     "U1", "U2", "U3", "U4", "U5", "R1", "R2", "R3", "R4", "R5", "R6", "D1", "D2", "D3", "D4", "D5",
                     "I11", "R7", "R8", "R9", "F1", "F2", "F3", "F4", "F5"):      # (errata 1: key retention, producers, verified files, the fetch route)
            self.assertIn(f"**{rule}.**", CONTRACT, rule)

    def test_the_envelope_table_is_the_indexes(self) -> None:
        table = {cells[0].strip("`"): cells for cells in rows(section(CONTRACT, 5).split("### 5.2")[0]) if cells[0].startswith("`")}
        self.assertEqual(set(INDEX["envelope"]), set(table))
        for name, rule in INDEX["envelope"].items():
            self.assertEqual("yes" if rule["required"] else "no", table[name][1], name)

    def test_the_parameter_tables_are_the_indexes(self) -> None:
        text = section(CONTRACT, 5)
        for heading, intent in (("### 5.2", "job.submit"), ("### 5.3", "job.cancel")):
            body = text.split(heading)[1].split("###")[0] if heading == "### 5.2" else text.split(heading)[1]
            table = {cells[0].strip("`"): cells for cells in rows(body) if len(cells) == 4 and cells[0].startswith("`") and cells[1] in {"yes", "no"}}
            self.assertEqual(set(INDEX["intents"][intent]["params"]), set(table), intent)
            for name, rule in INDEX["intents"][intent]["params"].items():
                self.assertEqual("yes" if rule["required"] else "no", table[name][1], f"{intent} {name}")
        self.assertIn("Default `\"1\"`", text)

    def test_the_status_table_is_the_indexes(self) -> None:
        table = {code(cells[0])[0]: cells for cells in rows(section(CONTRACT, 8).split("### 8.2")[0]) if cells[0].startswith("`")}
        self.assertEqual(set(STATUSES), set(table))
        for status in INDEX["statuses"]:
            self.assertEqual("yes" if status["final"] else "no", table[status["status"]][2], status["status"])

    def test_the_allowed_moves_table_is_the_indexes(self) -> None:
        body = section(CONTRACT, 8).split("### 8.3")[1].split("###")[0]
        found = {}
        for cells in rows(body):
            if cells[0].startswith("`"):
                found[tuple(code(cells[0]))] = code(cells[1])
        expected = {(source,): targets for source, targets in INDEX["transitions"].items() if targets}
        expected[tuple(sorted(source for source, targets in INDEX["transitions"].items() if not targets))] = []
        self.assertEqual({tuple(sorted(key)): value for key, value in expected.items()}, {tuple(sorted(key)): value for key, value in found.items()})
        self.assertIn("SUCCEEDED", "".join("".join(key) for key in found))

    def test_the_error_table_is_the_indexes(self) -> None:
        table = [(int(cells[0]), code(cells[1])[0], cells[2]) for cells in rows(section(CONTRACT, 10).split("### 10.2")[0]) if re.fullmatch(r"\d{3}", cells[0])]
        self.assertEqual({(item["http"], item["code"]) for item in INDEX["errors"]}, {(http, name) for http, name, _shape in table})
        self.assertEqual(len(table), len(set(table)))
        for item in INDEX["errors"]:
            shape = {"refusal": "1", "intent_answer": "2"}[item["shape"]]
            self.assertIn((item["http"], item["code"], shape), table)

    def test_the_limits_quoted_are_the_codes(self) -> None:
        limits = INDEX["limits"]
        for text in (f"{limits['objective_max']:,} characters", f"{limits['intent_body_bytes'] // 1024} KiB", f"{limits['writes_per_minute']} times a minute", f"{limits['envelope_lifetime_seconds'] // 60} minutes",
                     f"{limits['issued_at_future_seconds']} seconds", f"{limits['plan_lifetime_seconds'] // 60} minutes", f"{limits['reason_max']} characters",
                     f"at most {limits['document_ids_max']}", f"{limits['document_bytes_max'] // (1024 * 1024)} MB", f"{limits['documents_bytes_per_job_max'] // (1024 * 1024)} MB in all",
                     f"{limits['document_name_max']} characters", f"{limits['result']['files_changed_max']} files", f"{limits['result']['checks_max']} checks", f"{limits['result']['decisions_max']} decisions",
                     f"{limits['result']['risks_max']} risks", f"{limits['result']['artifacts_max']} artifacts", f"{limits['result']['summary_max']:,} characters", f"{limits['job_tasks_max']} tasks",
                     f"{limits['needs_max']} `needs`", "1 to 128 characters", f"at most {limits['concurrent_requests_per_listener']} served at once",
                     f"at most {limits['uploads_per_window']} uploads in {limits['upload_window_seconds'] // 60} minutes", f"at most {limits['uploads_at_once']} uploads at once",
                     f"{limits['uploads_per_principal_at_once']} at once per principal", f"at most {limits['waiting_documents_max']} documents and {limits['waiting_bytes_max'] // (1024 * 1024)} MB waiting",
                     f"at most {limits['person_bytes_max'] // (1024 * 1024)} MB kept", f"{limits['unattached_document_hours']} hours"):
            with self.subTest(text):
                self.assertIn(text, section(CONTRACT, 3) + section(CONTRACT, 5) + section(CONTRACT, 6) + section(CONTRACT, 9))

    def test_the_conformance_section_names_the_fixture_options_and_the_real_suite_size(self) -> None:
        text = section(CONTRACT, 13)
        for option in ("--host", "--port", "--token", "--token-file", "--read-only-token", "--submit-only-token", "--template", "--script", "--enable-control", "--schemas-dir", "X-Fixture: job-contract-v1"):
            self.assertIn(option, text)
        names = [name for name in dir(JobContractSuite) if name.startswith("test_")]
        self.assertGreaterEqual(len(names), 25)
        self.assertIn("at least 25 contract tests", text)
        self.assertNotRegex(CONTRACT, r"holds \d+ tests")
        for status in STATUSES:                              # every status of the index has its own test
            self.assertIn(f"test_the_status_{status.lower()}_is_reached_and_validated", names)
        self.assertIn("Python 3.12+", text)
        for module in ("test_job_contract_fixture", "test_job_contract_service", "test_job_contract_doc"):
            self.assertIn(module, text)
        for path in ("tests/fixtures/job_contract_server.py", "tests/job_contract_suite.py", "schemas/job-contract-v1.json"):
            self.assertIn(path, CONTRACT)
            self.assertTrue((ROOT / path).is_file(), path)

    def test_the_document_is_linked_and_names_no_product_or_model(self) -> None:
        self.assertIn("contracts/job-contract-v1.md", (ROOT / "docs" / "README.md").read_text(encoding="utf-8"))
        self.assertIn("contracts/job-contract-v1.md", (ROOT / "docs" / "jobs-api.md").read_text(encoding="utf-8"))
        self.assertIn("contracts/job-contract-v1.md", GUIDE)
        for path in (ROOT / "docs" / "contracts" / "job-contract-v1.md", ROOT / "tests" / "fixtures" / "job_contract_server.py", ROOT / "tests" / "job_contract_suite.py"):
            self.assertIsNone(re.search(NEUTRALITY, path.read_text(encoding="utf-8"), re.I), path.name)
        for neutral in ("example-project", "example-automation", "controller.example.test"):
            self.assertIn(neutral, CONTRACT)
        self.assertNotRegex(CONTRACT, r"(?i)example-corp|chainfire|workstation-specific|192\.168\.|\b10\.\d+\.\d+\.\d+")


# ================================================================================================ the examples are real
class ExampleTests(IntentWorld):
    def setUp(self) -> None:
        super().setUp()
        self.service._now = lambda: FIXED_NOW

    def of(self, predicate) -> list[dict]:
        return [block for block in BLOCKS if predicate(block)]

    def test_every_json_example_parses_and_the_kinds_the_document_promises_are_there(self) -> None:
        self.assertGreaterEqual(len(BLOCKS), 30)
        reads = self.of(lambda b: "job" in b and "contract_version" in b)
        self.assertEqual(set(STATUSES), {block["job"]["status"] for block in reads})      # one example of every status
        self.assertTrue({"SUCCEEDED", "NEEDS_HUMAN", "CANCELLED", "UNKNOWN", "RUNNING"} <= {block["status"] for block in self.of(lambda b: "final" in b)})
        self.assertTrue({"intent_type", "outcome", "supported_contract_versions", "document_id"} <= {key for block in BLOCKS for key in block})

    def test_the_envelopes_pass_the_real_validation(self) -> None:
        envelopes = self.of(lambda b: "intent_type" in b and "idempotency_key" in b)
        self.assertEqual({"job.submit", "job.cancel"}, {block["intent_type"] for block in envelopes})
        for envelope in envelopes:
            with self.subTest(intent=envelope["intent_type"]):
                self.service.validate_envelope(envelope)
                self.service.specs[envelope["intent_type"]].validate(envelope["target"], envelope["params"])
                self.assertEqual("1", envelope["params"].get("contract_version", "1"))

    def test_every_job_read_validates_against_the_status_schema_and_is_consistent(self) -> None:
        for block in self.of(lambda b: "job" in b and "contract_version" in b):
            job = block["job"]
            with self.subTest(status=job["status"]):
                jsonschema.validate(block, STATUS_SCHEMA)
                self.assertIn(job["status"], external_jobs.STATUSES)
                self.assertEqual(bool(job["status"] == "NEEDS_HUMAN" and job["tasks"] == []), bool(job["needs"]))
                self.assertEqual(job["status"] in {"QUEUED"}, job["plan_id"] is None)
                if job["status"] in {"QUEUED", "PLANNING", "NEEDS_HUMAN"}:
                    self.assertEqual([], job["tasks"])

    def test_every_result_validates_against_the_result_schema_and_follows_the_rules(self) -> None:
        for block in self.of(lambda b: "final" in b):
            with self.subTest(status=block["status"]):
                jsonschema.validate(block, RESULT_SCHEMA)
                self.assertEqual(block["status"] in FINAL, block["final"])
                self.assertEqual(block["status"] == "CANCELLED", block["preserved"] is not None)
                for artifact in block["artifacts"]:
                    self.assertTrue(artifact["kind"] != "commit" or artifact["sha256"] is None)       # a digest is never invented

    def test_the_file_and_producer_examples_are_consistent_with_each_other_and_the_rules(self) -> None:
        import hashlib
        from urllib.parse import parse_qs, urlsplit
        results = [block for block in self.of(lambda b: "final" in b) if any(item["kind"] == "file" for item in block["artifacts"])]
        self.assertTrue(results)
        for block in results:
            commits = [item["ref"] for item in block["artifacts"] if item["kind"] == "commit"]
            produced = {item["path"]: item["change"] for item in block["files_changed"]}
            for artifact in (item for item in block["artifacts"] if item["kind"] == "file"):
                with self.subTest(path=artifact["ref"]):
                    self.assertIn(artifact["commit"], commits)
                    self.assertNotEqual("DELETED", produced.get(artifact["ref"]))      # (a deleted file has no artifact)
                    self.assertIn(artifact["ref"], produced)
                    if artifact["type"] == "file":
                        link = urlsplit(artifact["fetch"])
                        query = parse_qs(link.query)
                        self.assertEqual(f"/api/v1/external-jobs/{block['job_id']}/files", link.path)
                        self.assertEqual(([artifact["commit"]], [artifact["ref"]]), (query["commit"], query["path"]))
                        self.assertRegex(artifact["sha256"], r"^[0-9a-f]{64}$")
                    else:
                        self.assertNotIn("fetch", artifact)
                        self.assertIsNone(artifact["sha256"])
            for entry in block["producers"]:
                self.assertIn(entry["role"], external_jobs.ROLES)
                self.assertEqual(set(RESULT_SCHEMA["properties"]["producers"]["items"]["required"]), set(entry))
        text = CONTRACT.split("### 9.1")[1]
        body = b"# New guide\nA file the job added.\n"
        self.assertIn(hashlib.sha256(body).hexdigest(), text)      # the digest of the example exchange is the digest of the bytes it shows
        self.assertIn(f"Content-Length: {len(body)}", text)
        self.assertEqual(len(body), next(item["size"] for item in results[0]["artifacts"] if item["ref"] == "docs/new-guide.md"))

    def test_the_new_limits_and_rules_are_stated_with_the_indexs_numbers(self) -> None:
        result = INDEX["limits"]["result"]
        for text in (f"{result['file_fetch_bytes_max']:,} bytes", "10 MiB", f"{result['file_hash_bytes_max'] // (1024 * 1024)} MiB", f"at most {result['producers_max']}", "`limits.result.file_fetch_bytes_max`"):
            self.assertIn(text, section(CONTRACT, 7) + section(CONTRACT, 9), text)
        self.assertIn("In this implementation both are kept in append-only tables that no retention task", section(CONTRACT, 11).replace("\n  ", " "))
        self.assertIn("no retention task", CONTRACT.replace("\n  ", " "))
        flat = " ".join(CONTRACT.split())
        for phrase in ("`413 too_large` (not `404`)", "latest verified attempt", "fetch them only from a final result", "`SIGTERM`", "The answer to the attach request is"):
            self.assertIn(phrase, flat, phrase)

    def test_the_python_examples_of_the_guide_are_valid_programs(self) -> None:
        import ast
        programs = re.findall(r"```python\n(.*?)\n```", GUIDE, re.S)
        self.assertGreaterEqual(len(programs), 2)
        for program in programs:
            ast.parse(program)

    def test_the_contract_read_example_is_what_the_code_answers(self) -> None:
        reads = self.of(lambda b: "supported_contract_versions" in b)
        self.assertEqual([external_jobs.contract_document()], reads)

    def test_the_version_refusals_are_the_codes_words(self) -> None:
        words = external_jobs.contract_version_refusal("2")
        self.assertIsNotNone(words)
        self.assertIsNone(external_jobs.contract_version_refusal("1"))
        found = self.of(lambda b: b.get("error") == "unsupported_contract_version" or (b.get("error") == "invalid_intent" and "contract version" in str(b.get("message"))))
        self.assertEqual(2, len(found))
        for block in found:
            self.assertEqual(words, block["message"])
        self.assertEqual({"unsupported_contract_version", "invalid_intent"}, {block["error"] for block in found})

    def test_the_refusals_have_the_two_shapes(self) -> None:
        first = self.of(lambda b: isinstance(b.get("error"), str))
        self.assertTrue({"invalid_intent", "conflict", "not_found", "forbidden", "unauthenticated", "expired", "too_large", "unsupported_contract_version"} <= {block["error"] for block in first})
        known = {item["code"] for item in INDEX["errors"] if item["shape"] == "refusal"}
        for block in first:
            if block["error"] in {"<code>"}:
                continue
            self.assertEqual({"schema_version", "error", "message"}, set(block))
            self.assertIn(block["error"], known)
        second = self.of(lambda b: isinstance(b.get("error"), dict) and "outcome" in b)
        self.assertGreaterEqual(len(second), 2)
        for block in second:
            self.assertEqual("FAILED", block["outcome"])
            self.assertEqual({"message", "type"}, set(block["error"]))

    def test_the_intent_answers_have_the_shape_the_pipeline_gives(self) -> None:
        for block in self.of(lambda b: "outcome" in b and b["outcome"] == "SUCCEEDED"):
            with self.subTest(intent=block["intent_type"]):
                self.assertTrue({"schema_version", "intent_id", "intent_type", "target", "outcome", "idempotent_replay"} <= set(block))
                self.assertRegex(block["intent_id"], r"^intent-[0-9a-f]{32}$")
                if block["intent_type"] == "job.submit":
                    self.assertEqual({"job_id", "message", "request_id", "status"}, set(block["result"]))
                    self.assertIn(block["result"]["status"], external_jobs.STATUSES)
                elif not block["result"]["already_cancelled"]:
                    self.assertEqual({"already_cancelled", "cancelled_tasks", "job_id", "message", "not_cancelled_tasks", "stage"}, set(block["result"]))
                else:
                    self.assertEqual({"already_cancelled", "job_id", "message"}, set(block["result"]))

    def test_the_upload_examples_have_the_upload_shape(self) -> None:
        uploads = self.of(lambda b: "document_id" in b and "scan" in b)
        self.assertEqual(2, len(uploads))
        for block in uploads:
            self.assertEqual({"digest", "document_id", "media_type", "name", "scan", "size"}, set(block))
            self.assertEqual({"findings", "needs_confirmation", "status", "summary"}, set(block["scan"]))


# ================================================================================================ addendum 1 (FC-28): the completion callback
SQL70 = (ROOT / "src" / "forgecommand" / "migrations" / "070_job_callbacks.sql").read_text(encoding="utf-8")


class CallbackAddendumTests(unittest.TestCase):
    ADDENDUM = CONTRACT.split("### 14.2 Addendum 1 (2026-10-22): completion callback")[1]
    FLAT = " ".join(ADDENDUM.split())

    def test_the_addendum_is_a_subsection_of_14_listed_in_the_history_and_in_the_index(self) -> None:
        self.assertEqual([str(number) for number in range(1, 15)], re.findall(r"^## (\d+)\. ", CONTRACT, re.M))      # (still fourteen sections)
        self.assertIn("### 14.2 Addendum 1 (2026-10-22): completion callback", CONTRACT)
        history = section(CONTRACT, 14).split("### 14.2")[0]
        (row,) = [cells for cells in rows(history) if cells[0] == "1, addendum 1"]
        self.assertEqual("2026-10-22", row[1])
        for phrase in ("callback_url", "completion-callback", "job.finished", "job.needs_human", "X-ForgeCommand-Signature", "K1 to K14", "P1"):
            self.assertIn(phrase, row[2])
        (entry,) = INDEX["addenda"]
        self.assertEqual(("1", "2026-10-22", "completion-callback"), (entry["id"], entry["date"], entry["feature"]))
        self.assertEqual(list(external_jobs.FEATURES), INDEX["features"])
        self.assertEqual("1", INDEX["contract_version"])
        self.assertIn("`contract_version` stays `\"1\"`", self.ADDENDUM)

    def test_rule_p1_is_amended_in_the_contracts_words(self) -> None:
        polling = section(CONTRACT, 11)
        self.assertIn("Polling is always available and remains the authority; a callback, when used, only signals that a read is worth doing now", " ".join(polling.split()))
        self.assertNotIn("There is no push in version 1", CONTRACT)

    def test_the_k_rules_are_all_there_in_order(self) -> None:
        found = re.findall(r"\*\*K(\d+)\. ", self.ADDENDUM)
        self.assertEqual([str(number) for number in range(1, 15)], found)

    def test_the_worked_signature_example_is_verified_by_the_code_and_the_reference_verifier(self) -> None:
        from forgecommand import job_callbacks
        from tests.fixtures import job_callback_verify as verifier
        secret = re.search(r"secret: `([0-9a-f]{64})`", self.ADDENDUM).group(1)
        stamp = int(re.search(r"timestamp: `([0-9]+)`", self.ADDENDUM).group(1))
        header = re.search(r"X-ForgeCommand-Signature: (sha256=[0-9a-f]{64})", self.ADDENDUM).group(1)
        body = re.search(r"```text\n(\{\"event\".*?)\n```", self.ADDENDUM).group(1).encode()
        self.assertEqual(header, job_callbacks.sign(secret, stamp, body))
        self.assertEqual(header, verifier.signature(secret, stamp, body))
        self.assertEqual(verifier.VALID, verifier.verify({"x-forgecommand-timestamp": str(stamp), "X-ForgeCommand-Signature": header}, body, [secret], stamp + 60))
        self.assertEqual(body.decode(), job_callbacks.body_bytes("job.finished", "job-0123456789abcdef", "SUCCEEDED", True))      # (the body in the document is the body the code makes)
        self.assertEqual(["event", "job_id", "status", "final", "result_url", "schema_version"], list(json.loads(body)))
        self.assertEqual(header, "sha256=" + __import__("hmac").new(secret.encode(), str(stamp).encode() + b"." + body, __import__("hashlib").sha256).hexdigest())      # (the scheme as stated, with nothing of ours)

    def test_the_numbers_and_names_the_addendum_states_are_the_codes(self) -> None:
        from forgecommand import job_callbacks as jc
        from tests.fixtures import job_callback_verify as verifier
        for text in ("at most 10 times per job", "Up to 4 attempts", "10, 60 and 300 seconds", "timeout of 10 seconds", "more than 5 minutes", "at least 24 hours", "at most 2,048 bytes".replace("at most ", ""),
                     "at most 7 days", "24 hours unless chosen", "not 80, 443 or 1024 to 65535", "at most every 5 seconds"):
            self.assertIn(text.replace("at most 2,048 bytes", "2,048 bytes"), self.FLAT, text)
        self.assertEqual((10, 60, 300), jc.RETRY_DELAYS)
        self.assertEqual((4, 10, 10.0, 5.0, 2048), (jc.MAX_ATTEMPTS, jc.MAX_NEEDS_HUMAN, jc.SEND_SECONDS, jc.SWEEP_SECONDS, jc.MAX_URL_BYTES))
        self.assertEqual((300, 86400), (verifier.TOLERANCE_SECONDS, verifier.RETENTION_SECONDS))
        self.assertEqual((24 * 3600, 7 * 24 * 3600, (80, 443)), (jc.OVERLAP_DEFAULT_SECONDS, jc.OVERLAP_MAX_SECONDS, jc.OPEN_PORTS))
        for header in (jc.HEADER_EVENT, jc.HEADER_DELIVERY, jc.HEADER_TIMESTAMP, jc.HEADER_SIGNATURE):
            self.assertIn(f"`{header}`", self.ADDENDUM)
        self.assertEqual(("job.finished", "job.needs_human"), jc.EVENTS)
        for event in jc.EVENTS:
            self.assertIn(f"`{event}`", self.ADDENDUM)
        self.assertEqual(external_jobs.JOB_ROUTE_PREFIX, jc.JOB_READ_PATH.split("/")[3])

    def test_the_error_codes_of_the_read_are_the_closed_set_of_the_code_and_the_migration(self) -> None:
        from forgecommand import job_callbacks as jc
        documented = set(re.search(r"closed set \(((?:`[a-z_]+`(?:, )?)+)\)", self.ADDENDUM).group(1).replace("`", "").split(", "))
        self.assertEqual(set(jc.ERRORS), documented)
        migration = set(re.search(r"last_error IN \(([^)]*)\)", SQL70).group(1).replace("'", "").replace(" ", "").split(","))
        self.assertEqual(set(jc.ERRORS), migration)
        self.assertEqual({"pending", "delivered", "failed", "refused"}, set(re.search(r"state TEXT NOT NULL CHECK\(state IN \(([^)]*)\)\)", SQL70.split("CREATE TABLE job_callback_deliveries")[1]).group(1).replace("'", "").replace(" ", "").split(",")))

    def test_the_callback_example_validates_against_the_revised_status_schema(self) -> None:
        (block,) = [item for item in BLOCKS if set(item) == {"callback"}]
        read = next(item for item in BLOCKS if "job" in item and "contract_version" in item and item["job"]["status"] == "SUCCEEDED")
        jsonschema.validate({**read, "job": {**read["job"], **block}}, STATUS_SCHEMA)
        jsonschema.validate({**read, "job": {**read["job"], "callback": None}}, STATUS_SCHEMA)
        jsonschema.validate(read, STATUS_SCHEMA)      # (a read from before the addendum still validates)
        for bad in ({"transport": "ftp", "events": []}, {"transport": "https"}, {"transport": "https", "events": [{"event": "job.finished"}]},
                    {"transport": "https", "events": [], "url": "https://receiver.example.test/hook"}, {"transport": "https", "events": [{**block["callback"]["events"][0], "attempts": 5}]},
                    {"transport": "https", "events": [{**block["callback"]["events"][0], "url": "x"}]}):
            with self.subTest(bad=bad), self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate({**read, "job": {**read["job"], "callback": bad}}, STATUS_SCHEMA)
        self.assertNotIn("url", block["callback"])

    def test_the_status_schema_gained_only_an_optional_callback_and_the_packaged_copy_is_the_same(self) -> None:
        old = json.loads((ORIGINAL / "job-status-v1.schema.json").read_text(encoding="utf-8"))
        self.assertEqual([], widened(old, STATUS_SCHEMA))
        job = STATUS_SCHEMA["properties"]["job"]
        self.assertNotIn("callback", job["required"])
        self.assertEqual({"callback", "started_at", "completed_at"}, set(job["properties"]) - set(old["properties"]["job"]["properties"]))      # (the first two came with errata 1)
        self.assertEqual((SCHEMAS / "job-status-v1.schema.json").read_bytes(), (PACKAGED / "job-status-v1.schema.json").read_bytes())
        self.assertEqual((SCHEMAS / "job-contract-v1.json").read_bytes(), (PACKAGED / "job-contract-v1.json").read_bytes())

    def test_the_fixture_options_the_document_names_are_the_fixtures(self) -> None:
        import subprocess
        import sys
        helped = subprocess.run([sys.executable, "-I", str(ROOT / "tests" / "fixtures" / "job_contract_server.py"), "--help"], capture_output=True, text=True, timeout=60).stdout
        for option in ("--callback-secret", "--callback-second-secret", "--callback-host", "--callback-plain-http", "--callback-retry-seconds"):
            self.assertIn(option, helped)
            self.assertIn(f"`{option}", section(CONTRACT, 13))
        self.assertIn("POST /fixture/v1/callbacks", section(CONTRACT, 13))
        self.assertIn("tests/fixtures/job_callback_verify.py", CONTRACT)
        self.assertTrue((ROOT / "tests" / "fixtures" / "job_callback_verify.py").is_file())

    def test_the_contract_read_names_the_feature_and_says_what_a_client_does_with_it(self) -> None:
        text = " ".join(section(CONTRACT, 4).split())
        self.assertIn("`features`", text)
        self.assertIn("MUST read this before it sends a parameter that belongs to a feature", text)
        self.assertIn("completion-callback", text)
        self.assertIn("MUST read it", self.FLAT)

    def test_the_receiver_rules_and_the_sender_defaults_are_stated(self) -> None:
        for phrase in ("MUST verify at least one signature", "comparing in constant time", "more than 5 minutes from its own clock", "deduplicate on `X-ForgeCommand-Delivery` for at least 24 hours",
                       "MUST ignore an event name it does not know", "never as status or as evidence", "SHOULD derive the read URL from its own configured base URL", "`result_url` is informational",
                       "Polling is always available and remains the authority", "Plain `http` needs an explicit opt-in on both sides", "Each environment's setup states its answer", "never followed", "at least once"):
            self.assertIn(phrase, self.FLAT, phrase)

    def test_the_addendum_and_the_index_name_no_product_or_model(self) -> None:
        self.assertIsNone(re.search(NEUTRALITY, self.ADDENDUM, re.I))
        self.assertIsNone(re.search(NEUTRALITY, json.dumps(INDEX), re.I))
        self.assertIn("example.test", self.ADDENDUM + json.dumps(INDEX) + (ROOT / "docs" / "jobs-api.md").read_text(encoding="utf-8"))


# ================================================================================================ the guide is the index too
class GuideAgreesTests(unittest.TestCase):
    def test_the_guide_names_every_status_route_parameter_and_error_code_of_the_index(self) -> None:
        table = GUIDE.split("## 7. Status reference")[1].split("## 8.")[0]
        rows_found = {code(cells[0])[0]: cells for cells in rows(table) if cells[0].startswith("`")}
        self.assertEqual(set(STATUSES), set(rows_found))
        for status in INDEX["statuses"]:
            self.assertEqual("yes" if status["final"] else "no", rows_found[status["status"]][2].split(",")[0], status["status"])
        for route in INDEX["routes"]:
            self.assertIn(route["path"], GUIDE, route["id"])
        for intent, spec in INDEX["intents"].items():
            self.assertIn(f"`{intent}`", GUIDE)
            for name in spec["params"]:
                self.assertIn(f"| `{name}` |", GUIDE, f"{intent} {name}")
        for error in INDEX["errors"]:
            self.assertIn(f"`{error['code']}`", GUIDE, error)
        for number, expected in ((16, "16 KiB"), (30, "30 a minute")):
            self.assertIn(expected, GUIDE)
        self.assertIn(f"{INDEX['limits']['objective_max']:,} characters", GUIDE)

    def test_the_guide_says_the_contract_wins_and_where_it_is(self) -> None:
        versioning = GUIDE.split("## 12. Versioning")[1]
        self.assertIn("contracts/job-contract-v1.md", versioning)
        self.assertRegex(versioning, r"(?i)the contract (document )?(is|wins)")
        self.assertIn("contract_version", versioning)
        self.assertIn("unsupported_contract_version", GUIDE)
        self.assertNotIn("are delivered in FC-21.3", GUIDE)
        self.assertNotIn("neither accepting a query string", GUIDE)


if __name__ == "__main__":
    unittest.main()
