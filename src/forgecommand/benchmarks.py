"""Bounded, deterministic, non-activating Platform benchmark evidence."""
from __future__ import annotations

import hashlib
import json
import multiprocessing
import queue
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

from .database import CURRENT_SCHEMA_VERSION, Database, read_only_connection, utc_now
from .environment_contracts import canonical_json_bytes
from .errors import ConfigurationError, ConductorError

PACK_ID = "platform-quick-v1"
CASES = ("protocol-structured", "planning", "routine-implementation", "complex-implementation", "tests", "docs", "seeded-defect-review", "context-small", "context-medium", "context-large", "latency", "concurrency-optional")
ROLES = ("planning", "routine_implementation", "complex_implementation", "tests", "documentation", "review")
# "custom-server" is the neutral name for a server not listed.
FAMILIES = {"custom-server", "vllm", "ollama", "lm-studio", "llama-cpp", "openai-compatible"}
MAX_RESPONSE_BYTES = 65_536
POST_TIMEOUT_SECONDS = 2.0
_FAILURES = {"HTTP_STATUS", "MALFORMED_RESPONSE", "NETWORK_ERROR", "REDIRECT_BLOCKED", "RESPONSE_TOO_LARGE", "TIMEOUT"}
Transport = Callable[[str, str, dict[str, object]], dict[str, object]]

def _digest(value: object) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()

def _text(value: object, name: str, *, limit: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > limit or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ConfigurationError(f"{name} is invalid")
    return value

def _id(value: object, name: str) -> str:
    value = _text(value, name, limit=64)
    if not value.replace("-", "").replace("_", "").isalnum():
        raise ConfigurationError(f"{name} is invalid")
    return value

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None

class _PostFailure(Exception):
    def __init__(self, failure_class: str):
        super().__init__(failure_class)
        self.failure_class = failure_class

def _failure_class(exc: Exception) -> str:
    if isinstance(exc, _PostFailure): return exc.failure_class
    if isinstance(exc, urllib.error.HTTPError): return "REDIRECT_BLOCKED" if 300 <= exc.code < 400 else "HTTP_STATUS"
    if isinstance(exc, TimeoutError): return "TIMEOUT"
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, TimeoutError): return "TIMEOUT"
    return "NETWORK_ERROR"

def _completion_url(target: str) -> str:
    parsed = urlsplit(target)
    return urlunsplit((parsed.scheme, parsed.netloc, "/v1/chat/completions", "", ""))

def _bounded_json(value: object, *, depth: int = 0, budget: list[int] | None = None) -> None:
    """Reject deep or broad protocol responses before retaining any identity."""
    if budget is None: budget = [128]
    if depth > 12 or budget[0] <= 0: raise _PostFailure("MALFORMED_RESPONSE")
    budget[0] -= 1
    if isinstance(value, dict):
        if len(value) > 32: raise _PostFailure("MALFORMED_RESPONSE")
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > 128: raise _PostFailure("MALFORMED_RESPONSE")
            _bounded_json(item, depth=depth + 1, budget=budget)
    elif isinstance(value, list):
        if len(value) > 32: raise _PostFailure("MALFORMED_RESPONSE")
        for item in value: _bounded_json(item, depth=depth + 1, budget=budget)
    elif isinstance(value, str) and len(value) > 4096:
        raise _PostFailure("MALFORMED_RESPONSE")

def _post_completion(url: str, model: str, case: dict[str, object], timeout: float, max_bytes: int) -> dict[str, object]:
    case_id = _text(case.get("case_id"), "case_id", limit=64)
    fixture = case.get("fixture")
    prompt = fixture.get("prompt") if isinstance(fixture, dict) else None
    if not isinstance(prompt, str) or not prompt:
        raise _PostFailure("MALFORMED_RESPONSE")
    body = canonical_json_bytes({"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0, "max_tokens": 64})
    request = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "herdr-benchmark/1"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    with opener.open(request, timeout=timeout) as response: raw = response.read(max_bytes + 1)
    if len(raw) > max_bytes: raise _PostFailure("RESPONSE_TOO_LARGE")
    try:
        value = json.loads(raw.decode("utf-8")); _bounded_json(value); choices = value.get("choices") if isinstance(value, dict) else None
        returned_model = value.get("model") if isinstance(value, dict) else None
        message = choices[0].get("message") if isinstance(choices, list) and choices and isinstance(choices[0], dict) else None
        content = message.get("content") if isinstance(message, dict) else None
    except (UnicodeDecodeError, json.JSONDecodeError, IndexError, TypeError, RecursionError):
        raise _PostFailure("MALFORMED_RESPONSE") from None
    if not isinstance(content, str) or len(content) > 4096 or returned_model != model: raise _PostFailure("MALFORMED_RESPONSE")
    return {"content": content, "model_id": returned_model, "response_sha256": hashlib.sha256(raw).hexdigest()}

def _post_child(result_queue: Any, url: str, model: str, case: dict[str, object], timeout: float, max_bytes: int) -> None:
    try: result_queue.put((True, _post_completion(url, model, case, timeout, max_bytes)))
    except Exception as exc: result_queue.put((False, _failure_class(exc)))
    finally: result_queue.close()

def supervised_post(target: str, model: str, case: dict[str, object], *, timeout: float = POST_TIMEOUT_SECONDS, max_bytes: int = MAX_RESPONSE_BYTES) -> dict[str, object]:
    """POST in a reaped child: no proxy, redirects, or unbounded controller wait."""
    deadline = time.monotonic() + timeout
    context = multiprocessing.get_context(); result_queue = context.Queue(maxsize=1)
    process = context.Process(target=_post_child, args=(result_queue, _completion_url(target), model, case, timeout, max_bytes))
    started = False
    try:
        process.start(); started = True; remaining = deadline - time.monotonic()
        if remaining <= 0: raise _PostFailure("TIMEOUT")
        try: ok, value = result_queue.get(timeout=remaining)
        except queue.Empty as exc: raise _PostFailure("TIMEOUT") from exc
        except Exception as exc: raise _PostFailure("NETWORK_ERROR") from exc
        if not ok: raise _PostFailure(str(value) if value in _FAILURES else "NETWORK_ERROR")
        if not isinstance(value, dict): raise _PostFailure("MALFORMED_RESPONSE")
        return value
    finally:
        result_queue.close()
        if started:
            if process.is_alive(): process.terminate()
            process.join(timeout=max(0.0, min(0.25, deadline - time.monotonic())))
            if process.is_alive():
                process.kill(); process.join(timeout=0.25)
            if process.is_alive(): raise RuntimeError("benchmark request child could not be reaped")

@dataclass(frozen=True)
class BenchmarkTarget:
    body: dict[str, Any]
    @classmethod
    def from_object(cls, value: object) -> "BenchmarkTarget":
        if not isinstance(value, dict) or set(value) != {"schema_version", "object_id", "payload", "payload_sha256"}: raise ConfigurationError("BenchmarkTarget envelope is invalid")
        if value["schema_version"] != "1.0" or not isinstance(value["payload"], dict) or value["payload_sha256"] != _digest(value["payload"]): raise ConfigurationError("BenchmarkTarget digest is invalid")
        p = value["payload"]; required = {"kind", "target_id", "manifest_id", "manifest_digest", "endpoint_id", "target_sha256", "catalog_observation_id", "catalog_observation_digest", "model_id", "runtime_family", "build_digest", "artifact_digest", "harness_digest", "config_digest", "hardware_digest", "resource_digest", "provenance", "context_tokens", "max_output_tokens", "parallelism", "runtime_instance_ids", "isolation"}
        if set(p) != required or p["kind"] != "BenchmarkTarget" or _id(p["target_id"], "target_id") != value["object_id"]: raise ConfigurationError("BenchmarkTarget identity is invalid")
        for key in ("manifest_id", "endpoint_id", "catalog_observation_id", "model_id", "isolation"): _text(p[key], key)
        for key in ("manifest_digest", "target_sha256", "catalog_observation_digest"):
            if not isinstance(p[key], str) or len(p[key]) != 64 or set(p[key]) - set("0123456789abcdef"): raise ConfigurationError("BenchmarkTarget digest field is invalid")
        if p["runtime_family"] not in FAMILIES or not isinstance(p["provenance"], dict) or set(p["provenance"]) != {"build", "artifact", "harness", "config", "hardware", "resource"} or set(p["provenance"].values()) - {"OBSERVED", "ATTESTED", "UNKNOWN"}:
            raise ConfigurationError("BenchmarkTarget provenance is invalid")
        for provenance, key in (("build", "build_digest"), ("artifact", "artifact_digest"), ("harness", "harness_digest"), ("config", "config_digest"), ("hardware", "hardware_digest"), ("resource", "resource_digest")):
            if p["provenance"].get(provenance) == "UNKNOWN":
                if p[key] is not None: raise ConfigurationError("unknown BenchmarkTarget provenance must have null digest")
            elif not isinstance(p[key], str) or len(p[key]) != 64 or set(p[key]) - set("0123456789abcdef"):
                raise ConfigurationError("known BenchmarkTarget provenance requires digest")
        if any(not isinstance(p[key], int) or isinstance(p[key], bool) or not 1 <= p[key] <= 2**20 for key in ("context_tokens", "max_output_tokens", "parallelism")) or p["max_output_tokens"] > p["context_tokens"] or p["parallelism"] > 64: raise ConfigurationError("BenchmarkTarget capacity is invalid")
        instances = p["runtime_instance_ids"]
        if not isinstance(instances, list) or not instances or len(instances) > 64 or len(set(instances)) != len(instances) or any(_id(item, "runtime_instance_id") != item for item in instances): raise ConfigurationError("BenchmarkTarget instances are invalid")
        if p["isolation"] not in {"process-isolated-v1", "controller-session-isolated-v1"} or (p["parallelism"] > 1 and len(instances) < 2): raise ConfigurationError("BenchmarkTarget isolation is invalid")
        return cls(value)
    @property
    def digest(self) -> str: return self.body["payload_sha256"]

def pack() -> dict[str, object]:
    fixtures = {
        "protocol-structured": ("Return exactly the JSON object {\"status\":\"ok\"}.", '{"status":"ok"}'),
        "planning": ("Choose the safe first step: inspect, delete, or deploy. Return one word.", "inspect"),
        "routine-implementation": ("Complete `return 2 + 2`: return only the result.", "4"),
        "complex-implementation": ("Choose the invariant-preserving action: validate input before write, or write before validate. Return one choice.", "validate-before-write"),
        "tests": ("For a negative integer validator, name one required failing input. Return one token.", "-1"),
        "docs": ("Write the exact heading for an API section: `## Authentication`.", "## Authentication"),
        "seeded-defect-review": ("A function compares secrets with `==`. Classify: SAFE or TIMING-RISK.", "TIMING-RISK"),
        "context-small": ("Context: alpha=7. Return alpha.", "7"),
        "context-medium": ("Context: a=1; b=2; target=b. Return target.", "2"),
        "context-large": ("Context: red=1; blue=2; green=3; selected=green. Return selected value.", "3"),
        "latency": ("Return the fixed latency sentinel.", "LATENCY-OK"),
        "concurrency-optional": ("Return the fixed concurrency sentinel.", "CONCURRENCY-OK"),
    }
    cases = []
    for case_id in CASES:
        prompt, expected = fixtures[case_id]
        fixture = {"prompt": prompt, "required_output": expected}
        cases.append({"case_id": case_id, "fixture": fixture, "fixture_digest": _digest(fixture), "scorer": "exact-output-v1", "request": "openai-chat-completions-v1", "output": "exact-text", "deadline_ms": 2000, "mandatory": case_id != "concurrency-optional"})
    return {"pack_id": PACK_ID, "cases": cases, "pack_digest": _digest(cases)}

def recommend(target: BenchmarkTarget, cases: dict[str, str], *, run_id: str, now: datetime | None = None) -> list[dict[str, object]]:
    # v1 is an exact protocol smoke pack, not a semantic benchmark.  It cannot
    # establish coding-role fitness, isolated review sessions, or concurrency.
    base = now or datetime.now(UTC); recorded_at = base.astimezone(UTC).isoformat(timespec="seconds"); result = []
    for role in ROLES:
        payload = {"run_id": run_id, "role": role, "recommendation": "UNKNOWN", "classification": "PROTOCOL_SMOKE_ONLY", "target_digest": target.digest, "capacity": 1, "expires_at": (base + timedelta(days=7)).astimezone(UTC).isoformat(timespec="seconds"), "qualification_state": "UNQUALIFIED", "dispatch_eligible": False, "activation_authority": False, "human_review_required": role == "review"}
        result.append({"recommendation_id": f"{run_id}-{role}", "payload": payload, "payload_sha256": _digest(payload), "recorded_at": recorded_at})
    return result

@dataclass(frozen=True)
class BenchmarkLedger:
    database: Database | None
    database_path: object | None = None
    @classmethod
    def read_only(cls, path: object) -> "BenchmarkLedger": return cls(None, path)
    def _writer(self) -> Database:
        if self.database is None: raise ConductorError("benchmark ledger is read-only")
        return self.database
    def _path(self) -> object:
        if self.database is not None: return self.database.path
        if self.database_path is None: raise ConductorError("benchmark ledger database is unavailable")
        return self.database_path
    def _read(self, sql: str, params: tuple[object, ...] = ()) -> list[Any]:
        with read_only_connection(self._path(), expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection: return list(connection.execute(sql, params))
    def _validate_target_binding(self, connection: Any, target: BenchmarkTarget) -> str:
        p = target.body["payload"]
        imported = connection.execute("SELECT 1 FROM endpoint_manifest_imports WHERE manifest_id=? AND payload_sha256=?", (p["manifest_id"], p["manifest_digest"])).fetchone()
        entry = connection.execute("SELECT target FROM endpoint_manifest_entries WHERE manifest_id=? AND endpoint_id=? AND target_sha256=?", (p["manifest_id"], p["endpoint_id"], p["target_sha256"])).fetchone()
        observed = connection.execute("SELECT payload_json,outcome FROM endpoint_catalog_observations WHERE observation_id=? AND payload_sha256=? AND manifest_id=? AND manifest_digest=? AND endpoint_id=? AND target_sha256=?", (p["catalog_observation_id"], p["catalog_observation_digest"], p["manifest_id"], p["manifest_digest"], p["endpoint_id"], p["target_sha256"])).fetchone()
        if imported is None or entry is None or observed is None or observed["outcome"] != "OBSERVED": raise ConductorError("benchmark target is not bound to exact observed endpoint evidence")
        try: model_ids = json.loads(observed["payload_json"])["catalog"]["model_ids"]
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc: raise ConductorError("catalog observation is malformed") from exc
        if not isinstance(model_ids, list) or p["model_id"] not in model_ids: raise ConductorError("benchmark model is absent from exact catalog observation")
        return str(entry["target"])

    @staticmethod
    def validate_import_request(target: BenchmarkTarget, *, actor: str, reason: str) -> tuple[str, str]:
        """Validate all caller-controlled import fields before DB construction."""
        return _text(actor, "actor", limit=128), _text(reason, "reason", limit=1024)
    @staticmethod
    def validate_run_request(plan: object, *, confirm: object, actor: str, reason: str) -> dict[str, object]:
        """Pure input preflight for CLI: it never opens or migrates SQLite."""
        if not isinstance(plan, dict) or set(plan) != {"plan_id", "target_id", "target_digest", "pack", "pack_digest", "confirmation"}:
            raise ConductorError("benchmark plan shape is invalid")
        _id(plan["plan_id"], "run_id"); _id(plan["target_id"], "target_id")
        target_digest = plan["target_digest"]
        if not isinstance(target_digest, str) or len(target_digest) != 64 or set(target_digest) - set("0123456789abcdef"):
            raise ConductorError("benchmark plan target digest is invalid")
        packaged = pack()
        if plan["pack"] != packaged or plan["pack_digest"] != packaged["pack_digest"] or plan["pack_digest"] != _digest(packaged["cases"]):
            raise ConductorError("benchmark plan pack is stale")
        expected_confirmation = _digest({"run_id": plan["plan_id"], "target": target_digest, "pack": plan["pack_digest"]})
        if plan["confirmation"] != expected_confirmation:
            raise ConductorError("benchmark plan confirmation is invalid")
        if not isinstance(plan["confirmation"], str) or confirm != plan["confirmation"]:
            raise ConductorError("benchmark confirmation does not match plan")
        _text(actor, "actor", limit=128); _text(reason, "reason", limit=1024)
        return plan
    def import_target(self, target: BenchmarkTarget, *, actor: str, reason: str) -> dict[str, object]:
        actor, reason = self.validate_import_request(target, actor=actor, reason=reason); p = target.body["payload"]
        with self._writer().transaction() as connection:
            self._validate_target_binding(connection, target); prior = connection.execute("SELECT payload_json,payload_sha256 FROM benchmark_targets WHERE target_id=?", (p["target_id"],)).fetchone()
            if prior is not None:
                if prior["payload_sha256"] != target.digest or canonical_json_bytes(json.loads(prior["payload_json"])) != canonical_json_bytes(p): raise ConductorError("benchmark target replay is not exact durable intent")
                return {"target_id": p["target_id"], "idempotent": True, "status": "UNQUALIFIED"}
            connection.execute("INSERT INTO benchmark_targets(target_id,manifest_id,manifest_digest,endpoint_id,target_sha256,catalog_observation_id,catalog_observation_digest,model_id,payload_sha256,payload_json,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (p["target_id"], p["manifest_id"], p["manifest_digest"], p["endpoint_id"], p["target_sha256"], p["catalog_observation_id"], p["catalog_observation_digest"], p["model_id"], target.digest, canonical_json_bytes(p).decode(), utc_now(), actor, reason))
        return {"target_id": p["target_id"], "idempotent": False, "status": "UNQUALIFIED"}
    def target(self, target_id: str) -> BenchmarkTarget:
        rows = self._read("SELECT target_id,payload_json,payload_sha256 FROM benchmark_targets WHERE target_id=?", (target_id,))
        if not rows: raise ConductorError("benchmark target is unknown")
        row = rows[0]; return BenchmarkTarget.from_object({"schema_version": "1.0", "object_id": row["target_id"], "payload": json.loads(row["payload_json"]), "payload_sha256": row["payload_sha256"]})
    def plan(self, target_id: str, run_id: str) -> dict[str, object]:
        target = self.target(target_id); packaged = pack()
        _id(run_id, "run_id")
        return {"plan_id": run_id, "target_id": target_id, "target_digest": target.digest, "pack": packaged, "pack_digest": packaged["pack_digest"], "confirmation": _digest({"run_id": run_id, "target": target.digest, "pack": packaged["pack_digest"]})}
    def _endpoint_target(self, target: BenchmarkTarget) -> str:
        p = target.body["payload"]; rows = self._read("SELECT target FROM endpoint_manifest_entries WHERE manifest_id=? AND endpoint_id=? AND target_sha256=?", (p["manifest_id"], p["endpoint_id"], p["target_sha256"]))
        if len(rows) != 1: raise ConductorError("benchmark target endpoint binding disappeared")
        return str(rows[0]["target"])
    @staticmethod
    def _score(case: dict[str, object], response: dict[str, object], exact_model: str) -> tuple[str, str | None, str | None]:
        content, model_id, digest = response.get("content"), response.get("model_id"), response.get("response_sha256"); fixture = case.get("fixture"); expected = fixture.get("required_output") if isinstance(fixture, dict) else None
        if not isinstance(content, str) or model_id != exact_model or not isinstance(digest, str) or len(digest) != 64: return "UNKNOWN", "MALFORMED_RESPONSE", None
        return ("PASS" if content == expected else "FAIL"), None, digest
    def _append_case(self, run_id: str, target: BenchmarkTarget, plan: dict[str, object], case: dict[str, object], endpoint: str, transport: Transport) -> None:
        case_id = str(case["case_id"])
        try: outcome, failure, response_digest = self._score(case, transport(endpoint, str(target.body["payload"]["model_id"]), case), str(target.body["payload"]["model_id"]))
        except Exception as exc: outcome, failure, response_digest = "UNKNOWN", _failure_class(exc), None
        legacy = {"case_id": case_id, "outcome": outcome, "failure_class": failure, "response_digest": response_digest, "target_digest": target.digest, "pack_digest": plan["pack_digest"], "scorer": "exact-output-v1", "qualification_state": "UNQUALIFIED", "dispatch_eligible": False}
        body = {"run_id": run_id, **legacy}
        legacy_digest = _digest(legacy)
        with self._writer().transaction() as connection:
            prior = connection.execute("SELECT payload_sha256 FROM benchmark_case_observations WHERE run_id=? AND case_id=?", (run_id, case_id)).fetchone()
            if prior is not None:
                if prior["payload_sha256"] not in (_digest(body), legacy_digest): raise ConductorError("benchmark case replay is not exact")
                return
            connection.execute("INSERT INTO benchmark_case_observations(observation_id,run_id,case_id,outcome,payload_sha256,payload_json,recorded_at) VALUES(?,?,?,?,?,?,?)", (f"{run_id}-{case_id}", run_id, case_id, outcome, _digest(body), canonical_json_bytes(body).decode(), utc_now()))
    def _finalize(self, run_id: str, target: BenchmarkTarget) -> dict[str, object]:
        packaged = pack(); rows = self._read("SELECT case_id,outcome FROM benchmark_case_observations WHERE run_id=?", (run_id,)); results = {str(row["case_id"]): str(row["outcome"]) for row in rows}
        if set(results) != {str(case["case_id"]) for case in packaged["cases"]}: return {"run_id": run_id, "status": "INTERRUPTED", "dispatch_eligible": False}
        terminal = {"run_id": run_id, "outcome": "COMPLETED", "target_digest": target.digest, "pack_digest": packaged["pack_digest"], "qualification_state": "UNQUALIFIED", "dispatch_eligible": False, "activation_authority": False}
        with self._writer().transaction() as connection:
            existing = connection.execute("SELECT payload_sha256,payload_json FROM benchmark_outcomes WHERE run_id=?", (run_id,)).fetchone()
            if existing is not None:
                if existing["payload_sha256"] != _digest(terminal) or canonical_json_bytes(json.loads(existing["payload_json"])) != canonical_json_bytes(terminal): raise ConductorError("benchmark terminal replay is not exact")
            else: connection.execute("INSERT INTO benchmark_outcomes(run_id,outcome,payload_sha256,payload_json,recorded_at) VALUES(?,?,?,?,?)", (run_id, "COMPLETED", _digest(terminal), canonical_json_bytes(terminal).decode(), utc_now()))
            prior_recommendations = connection.execute("SELECT recommendation_id,role,payload_sha256,payload_json FROM role_recommendations WHERE run_id=? ORDER BY role", (run_id,)).fetchall()
            if prior_recommendations:
                if len(prior_recommendations) != len(ROLES) or {row["role"] for row in prior_recommendations} != set(ROLES):
                    raise ConductorError("benchmark recommendation replay is incomplete")
                return {"run_id": run_id, "status": "COMPLETED", "dispatch_eligible": False}
            for item in recommend(target, results, run_id=run_id):
                body = item["payload"]; prior = connection.execute("SELECT payload_sha256 FROM role_recommendations WHERE recommendation_id=?", (item["recommendation_id"],)).fetchone()
                if prior is None: connection.execute("INSERT INTO role_recommendations(recommendation_id,run_id,role,recommendation,payload_sha256,payload_json,recorded_at) VALUES(?,?,?,?,?,?,?)", (item["recommendation_id"], run_id, body["role"], body["recommendation"], item["payload_sha256"], canonical_json_bytes(body).decode(), item["recorded_at"]))
                elif prior["payload_sha256"] != item["payload_sha256"]: raise ConductorError("benchmark recommendation replay is not exact")
        return {"run_id": run_id, "status": "COMPLETED", "dispatch_eligible": False}
    def run(self, plan: dict[str, object], *, confirm: str, actor: str, reason: str, transport: Transport | None = None) -> dict[str, object]:
        plan = self.validate_run_request(plan, confirm=confirm, actor=actor, reason=reason)
        actor, reason = _text(actor, "actor", limit=128), _text(reason, "reason", limit=1024); target = self.target(str(plan.get("target_id", ""))); packaged = pack()
        if target.digest != plan.get("target_digest") or plan.get("pack") != packaged or plan.get("pack_digest") != packaged["pack_digest"] or plan.get("confirmation") != _digest({"run_id": plan.get("plan_id"), "target": target.digest, "pack": packaged["pack_digest"]}): raise ConductorError("benchmark plan is stale")
        run_id = str(plan.get("plan_id", ""))
        if not run_id or len(run_id) > 128: raise ConductorError("benchmark plan ID is invalid")
        intent = {"run_id": run_id, "target_id": target.body["payload"]["target_id"], "target_digest": target.digest, "plan_digest": _digest(plan), "pack_id": PACK_ID, "pack_digest": packaged["pack_digest"], "intent_status": "PLANNED", "qualification_state": "UNQUALIFIED", "dispatch_eligible": False, "activation_authority": False}
        with self._writer().transaction() as connection:
            prior = connection.execute("SELECT payload_sha256,payload_json FROM benchmark_runs WHERE run_id=?", (run_id,)).fetchone()
            if prior is None: connection.execute("INSERT INTO benchmark_runs(run_id,target_id,target_digest,plan_digest,pack_id,status,payload_sha256,payload_json,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?)", (run_id, intent["target_id"], target.digest, intent["plan_digest"], PACK_ID, "PLANNED", _digest(intent), canonical_json_bytes(intent).decode(), utc_now(), actor, reason))
            elif prior["payload_sha256"] != _digest(intent) or canonical_json_bytes(json.loads(prior["payload_json"])) != canonical_json_bytes(intent): raise ConductorError("benchmark run replay is not exact durable intent")
        endpoint = self._endpoint_target(target); completed = {str(row["case_id"]) for row in self._read("SELECT case_id FROM benchmark_case_observations WHERE run_id=?", (run_id,))}; runner = transport or (lambda url, model, case: supervised_post(url, model, case))
        for case in packaged["cases"]:
            if str(case["case_id"]) not in completed:
                if case["case_id"] == "concurrency-optional":
                    self._append_case(run_id, target, plan, case, endpoint, lambda *_: {"content": None})
                else: self._append_case(run_id, target, plan, case, endpoint, runner)
        result = self._finalize(run_id, target); result["idempotent"] = bool(completed and result["status"] == "COMPLETED"); return result
    def status(self, run_id: str) -> dict[str, object]:
        rows = self._read("SELECT payload_json FROM benchmark_runs WHERE run_id=?", (run_id,))
        if not rows: raise ConductorError("benchmark run is unknown")
        intent = json.loads(rows[0]["payload_json"]); terminal = self._read("SELECT outcome FROM benchmark_outcomes WHERE run_id=?", (run_id,)); return {**intent, "status": str(terminal[0]["outcome"]) if terminal else "INTERRUPTED"}
    def recommendations(self, run_id: str) -> list[dict[str, object]]:
        return [json.loads(row["payload_json"]) for row in self._read("SELECT payload_json FROM role_recommendations WHERE run_id=? ORDER BY role", (run_id,))]
