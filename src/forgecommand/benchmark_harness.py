"""Benchmark harness: subjects, task sets, trials, and human rework annotations.

Evidence only.  Every write here is an append to one of the four schema-36
tables (``benchmark_subjects``, ``benchmark_task_sets``, ``benchmark_trials``,
``benchmark_annotations``); a trial is an observation, never a decision.  This
module has no writer for adapter enablement, Fleet, qualification, or
capability state, and a test enforces that structurally and by snapshot.

Summaries are derived by query every time they are asked for; nothing is stored
as a counter, and historical rows are never changed, so a comparison made today
can be repeated later with the same answer.  A measurement that was not
reported stays NULL: it is excluded from means and sums and counted as unknown,
never turned into zero.  ``compare`` refuses subjects that were not measured on
the identical task set and scorer.
"""
from __future__ import annotations

import json
import statistics
from collections import Counter
from datetime import datetime
from typing import Any, Mapping

from .database import CURRENT_SCHEMA_VERSION, Database, read_only_connection, utc_now
from .environment_contracts import canonical_json_bytes, payload_sha256
from .errors import ConfigurationError, ConductorError
from .machines import LOCAL_MACHINE_ID
from .runtime.omp import canonical_capability_id, capability_label

OUTCOMES = ("SUCCESS", "FAILURE", "CANCELED", "UNKNOWN")
_ACCEPTED_STATES = {"ACCEPTED"}
_REJECTED_STATES = {"FAILED", "CANCELED"}
_HEX = set("0123456789abcdef")


def _id(value: Any, name: str) -> str:
    import re
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value):
        raise ConfigurationError(f"{name} must be a stable identifier (letters, digits, '.', '_' or '-')")
    return value


def _text(value: Any, name: str, *, limit: int = 1024, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not value.strip() or len(value.encode("utf-8")) > limit or any(ord(c) < 32 for c in value):
        raise ConfigurationError(f"{name} must be bounded, non-empty text")
    return value


def _digest(value: Any, name: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or set(value) - _HEX:
        raise ConfigurationError(f"{name} must be a lowercase SHA-256 digest")
    return value


def _count(value: Any, name: str, *, nullable: bool = True) -> int | None:
    if value is None and nullable:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ConfigurationError(f"{name} must be a non-negative integer, or unreported")
    return value


class BenchmarkHarness:
    """Append-only recorder and derived-summary reader for the benchmark harness tables."""

    def __init__(self, database: Database | None, *, database_path: object | None = None):
        self.database = database
        self.database_path = database_path

    @classmethod
    def read_only(cls, path: object) -> "BenchmarkHarness":
        return cls(None, database_path=path)

    # ----------------------------------------------------------------- plumbing
    def _writer(self) -> Database:
        if self.database is None:
            raise ConductorError("the benchmark harness is open read-only")
        return self.database

    def _read(self, sql: str, params: tuple[object, ...] = ()) -> list[Any]:
        if self.database is not None:
            return list(self.database.query(sql, params))
        with read_only_connection(self.database_path, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            return list(connection.execute(sql, params).fetchall())

    @staticmethod
    def _append(connection: Any, table: str, key: str, body: dict[str, Any], columns: Mapping[str, Any]) -> dict[str, Any]:
        """Insert one canonical row; an identical replay is idempotent, a different body under the same ID is refused."""
        rendered = canonical_json_bytes(body).decode("utf-8")
        digest = payload_sha256(body)
        prior = connection.execute(f"SELECT payload_sha256,payload_json FROM {table} WHERE {key}=?", (body[key],)).fetchone()
        if prior is not None:
            if prior["payload_sha256"] != digest or prior["payload_json"] != rendered:
                raise ConfigurationError(f"{body[key]!r} already exists with different content; benchmark records are immutable. Record a new ID instead.")
            return {"id": body[key], "digest": digest, "idempotent": True}
        names = [key, "payload_sha256", "payload_json", *columns]
        connection.execute(f"INSERT INTO {table}({','.join(names)}) VALUES({','.join('?' for _ in names)})", (body[key], digest, rendered, *columns.values()))
        return {"id": body[key], "digest": digest, "idempotent": False}

    @staticmethod
    def _audit(actor: str, reason: str) -> dict[str, Any]:
        return {"recorded_at": utc_now(), "recorded_by": _id(actor, "actor"), "reason": _text(reason, "reason", limit=4096)}

    # ------------------------------------------------------------------ subject
    def record_subject(self, *, subject_id: str, profile_type: str, adapter_id: str, version: str, actor: str, reason: str,
                       machine_id: str = LOCAL_MACHINE_ID, benchmark_target_id: str | None = None) -> dict[str, Any]:
        """A subject is one registered adapter profile (exact digest) measured on one machine at one version."""
        if profile_type not in {"ASSISTANT", "RUNTIME"}:
            raise ConfigurationError("subject profile_type must be ASSISTANT or RUNTIME")
        subject_id, machine_id, version = _id(subject_id, "subject_id"), _id(machine_id, "machine_id"), _text(version, "version", limit=128)
        table, key = ("assistant_adapter_profiles", "adapter_id") if profile_type == "ASSISTANT" else ("runtime_adapter_profiles", "runtime_adapter_id")
        with self._writer().transaction() as connection:
            row = connection.execute(f"SELECT payload_sha256,payload_json FROM {table} WHERE {key}=?", (_id(adapter_id, "adapter_id"),)).fetchone()
            if row is None:
                raise ConfigurationError(f"adapter profile {adapter_id!r} is not registered, so it cannot be a benchmark subject. Register it first.")
            configuration_digest = json.loads(row["payload_json"])["configuration_digest"]
            target_digest = None
            if benchmark_target_id is not None:
                target = connection.execute("SELECT payload_sha256 FROM benchmark_targets WHERE target_id=?", (_id(benchmark_target_id, "benchmark_target_id"),)).fetchone()
                if target is None:
                    raise ConfigurationError(f"benchmark target {benchmark_target_id!r} is unknown")
                target_digest = target["payload_sha256"]
            assistant = profile_type == "ASSISTANT"
            body = {"kind": "BenchmarkSubject", "subject_id": subject_id, "profile_type": profile_type,
                    "assistant_adapter_id": adapter_id if assistant else None, "assistant_adapter_digest": row["payload_sha256"] if assistant else None,
                    "runtime_adapter_id": None if assistant else adapter_id, "runtime_adapter_digest": None if assistant else row["payload_sha256"],
                    "benchmark_target_id": benchmark_target_id, "benchmark_target_digest": target_digest, "machine_id": machine_id,
                    "configuration_digest": configuration_digest, "version": version}
            columns = {name: body[name] for name in ("profile_type", "assistant_adapter_id", "assistant_adapter_digest", "runtime_adapter_id", "runtime_adapter_digest",
                                                    "benchmark_target_id", "benchmark_target_digest", "machine_id", "configuration_digest", "version")}
            return self._append(connection, "benchmark_subjects", "subject_id", body, {**columns, **self._audit(actor, reason)})

    # ----------------------------------------------------------------- task set
    def record_task_set(self, *, task_set_id: str, task_digests: list[str], scorer_id: str, scorer_version: str, actor: str, reason: str) -> dict[str, Any]:
        """A task set is a list of TaskBrief digests plus the scorer that judged them."""
        if not isinstance(task_digests, list) or not task_digests or len(task_digests) > 2048:
            raise ConfigurationError("a task set needs between 1 and 2048 TaskBrief digests")
        digests = sorted({_digest(item, "task digest") for item in task_digests})
        if len(digests) != len(task_digests):
            raise ConfigurationError("a task set may not list the same TaskBrief digest twice")
        scorer_id, scorer_version = _id(scorer_id, "scorer_id"), _text(scorer_version, "scorer_version", limit=128)
        body = {"kind": "BenchmarkTaskSet", "task_set_id": _id(task_set_id, "task_set_id"), "task_digests": digests,
                "scorer_id": scorer_id, "scorer_version": scorer_version,
                "task_set_digest": payload_sha256({"task_digests": digests}), "scorer_digest": payload_sha256({"scorer_id": scorer_id, "scorer_version": scorer_version})}
        columns = {"task_set_digest": body["task_set_digest"], "task_count": len(digests), "scorer_id": scorer_id, "scorer_version": scorer_version, "scorer_digest": body["scorer_digest"]}
        with self._writer().transaction() as connection:
            return self._append(connection, "benchmark_task_sets", "task_set_id", body, {**columns, **self._audit(actor, reason)})

    # -------------------------------------------------------------------- trial
    def record_trial(self, *, trial_id: str, subject_id: str, task_set_id: str, task_digest: str, run_id: str, outcome: str,
                     accepted: bool | None, wall_clock_ms: int | None, retries: int | None, failure_class: str | None,
                     actor: str, reason: str, review_decision_id: str | None = None, usage_observation_id: str | None = None,
                     explicit_usage: Mapping[str, Any] | None = None, explicit_source_note: str | None = None,
                     source: str = "FIXTURE", attempt_id: str | None = None) -> dict[str, Any]:
        """Record one observation.  Anything not reported must be None: it stays NULL and is never counted as zero."""
        if outcome not in OUTCOMES:
            raise ConfigurationError(f"trial outcome must be one of {list(OUTCOMES)}")
        if accepted is not None and not isinstance(accepted, bool):
            raise ConfigurationError("accepted must be true, false, or unreported")
        if source not in {"FIXTURE", "ATTEMPT"} or (source == "ATTEMPT") != (attempt_id is not None):
            raise ConfigurationError("a trial is either an attempt-derived trial naming its attempt or a fixture trial")
        trial_id, run_id, task_digest = _id(trial_id, "trial_id"), _id(run_id, "run_id"), _digest(task_digest, "task digest")
        wall_clock_ms, retries = _count(wall_clock_ms, "wall_clock_ms"), _count(retries, "retries")
        failure_class = _text(failure_class, "failure_class", limit=128, nullable=True)
        if usage_observation_id is not None and explicit_usage:
            raise ConfigurationError("take usage from an adapter usage observation or give explicit measurements, not both")
        with self._writer().transaction() as connection:
            subject = connection.execute("SELECT payload_sha256 FROM benchmark_subjects WHERE subject_id=?", (_id(subject_id, "subject_id"),)).fetchone()
            task_set = connection.execute("SELECT payload_sha256,payload_json FROM benchmark_task_sets WHERE task_set_id=?", (_id(task_set_id, "task_set_id"),)).fetchone()
            if subject is None or task_set is None:
                raise ConfigurationError("the trial's subject or task set is not recorded yet")
            if task_digest not in json.loads(task_set["payload_json"])["task_digests"]:
                raise ConfigurationError("the trial's task is not a member of its task set")
            if attempt_id is not None:
                # Schema 41 makes one attempt one trial (a unique index); say so plainly instead of surfacing a constraint error.
                other = connection.execute("SELECT trial_id FROM benchmark_trials WHERE attempt_id=? AND trial_id<>?", (attempt_id, trial_id)).fetchone()
                if other is not None:
                    raise ConfigurationError(
                        f"attempt {attempt_id!r} already backs benchmark trial {other['trial_id']!r}, and one attempt is counted as one trial. "
                        "Use that trial, or annotate it; benchmark records are immutable."
                    )
            binding = self._attempt_binding(connection, attempt_id, _id(subject_id, "subject_id")) if attempt_id is not None else {}
            metrics = self._usage(connection, usage_observation_id, explicit_usage, explicit_source_note)
            review = self._review(connection, review_decision_id)
            body = {"kind": "BenchmarkTrial", "trial_id": trial_id, "subject_id": subject_id, "subject_digest": subject["payload_sha256"],
                    "task_set_id": task_set_id, "task_set_record_digest": task_set["payload_sha256"], "task_digest": task_digest, "run_id": run_id,
                    "source": source, "attempt_id": attempt_id, "outcome": outcome, "accepted": accepted, "wall_clock_ms": wall_clock_ms,
                    "retries": retries, "failure_class": failure_class, **review, "usage_observation_id": usage_observation_id, **metrics, **binding}
            columns = {name: body[name] for name in ("subject_id", "subject_digest", "task_set_id", "task_set_record_digest", "task_digest", "run_id", "source", "attempt_id",
                                                    "outcome", "wall_clock_ms", "retries", "failure_class", "review_decision_id", "review_decision", "review_findings_count",
                                                    "usage_observation_id", "tokens_input", "tokens_input_source", "tokens_output", "tokens_output_source", "cost_minor",
                                                    "cost_currency", "cost_minor_source", "memory_bytes", "memory_bytes_source", "explicit_source_note")}
            columns["accepted"] = None if accepted is None else int(accepted)
            return self._append(connection, "benchmark_trials", "trial_id", body, {**columns, **self._audit(actor, reason)})

    @staticmethod
    def _attempt_binding(connection: Any, attempt_id: str, subject_id: str) -> dict[str, Any]:
        """Prove the attempt was produced by the subject being measured: attempt -> capability claim (and its machine) -> subject.

        The claim is controller-owned dispatch evidence.  The subject's side is the exact registered adapter profile's
        qualified capability and the machine it was recorded for.  Anything missing or different is refused, because crediting
        one subject with another subject's attempt would silently corrupt every comparison built on it.
        """
        claim = connection.execute("SELECT capability_id,machine_id FROM capability_claims WHERE attempt_id=?", (attempt_id,)).fetchone()
        if claim is None:
            raise ConfigurationError(f"attempt {attempt_id!r} has no recorded capability claim, so the benchmark cannot show which worker capability produced it. "
                                     "Record the trial as a fixture trial instead, or use an attempt that was dispatched through the controller.")
        subject = connection.execute("SELECT profile_type,assistant_adapter_id,runtime_adapter_id,machine_id FROM benchmark_subjects WHERE subject_id=?", (subject_id,)).fetchone()
        table, key, adapter = (("assistant_adapter_profiles", "adapter_id", subject["assistant_adapter_id"]) if subject["profile_type"] == "ASSISTANT"
                               else ("runtime_adapter_profiles", "runtime_adapter_id", subject["runtime_adapter_id"]))
        profile = connection.execute(f"SELECT payload_json FROM {table} WHERE {key}=?", (adapter,)).fetchone()
        qualified = None
        if profile is not None:
            qualification = json.loads(profile["payload_json"]).get("qualification_binding")
            qualified = qualification.get("capability_id") if isinstance(qualification, dict) else None
        if not isinstance(qualified, str) or not qualified:
            raise ConfigurationError(f"subject {subject_id!r} has no qualified capability recorded, so an attempt cannot be bound to it")
        if canonical_capability_id(claim["capability_id"]) != canonical_capability_id(qualified) or (claim["machine_id"] or LOCAL_MACHINE_ID) != subject["machine_id"]:
            raise ConfigurationError(
                f"attempt {attempt_id!r} ran on capability {capability_label(claim['capability_id'])!r} (machine {claim['machine_id'] or LOCAL_MACHINE_ID!r}), but subject "
                f"{subject_id!r} is capability {capability_label(qualified)!r} on machine {subject['machine_id']!r}. Derive the trial for the subject that produced the attempt.")
        return {"attempt_capability_id": claim["capability_id"], "attempt_machine_id": subject["machine_id"]}

    @staticmethod
    def _usage(connection: Any, observation_id: str | None, explicit: Mapping[str, Any] | None, note: str | None) -> dict[str, Any]:
        empty = {name: None for name in ("tokens_input", "tokens_input_source", "tokens_output", "tokens_output_source", "cost_minor", "cost_currency",
                                         "cost_minor_source", "memory_bytes", "memory_bytes_source", "explicit_source_note")}
        if observation_id is not None:
            row = connection.execute("SELECT * FROM adapter_usage_observations WHERE observation_id=?", (_id(observation_id, "usage_observation_id"),)).fetchone()
            if row is None:
                raise ConfigurationError(f"adapter usage observation {observation_id!r} is unknown")
            def pick(column: str) -> tuple[int | None, str | None]:
                return (None, None) if row[column] is None else (int(row[column]), "ADAPTER_USAGE")
            result = dict(empty)
            result["tokens_input"], result["tokens_input_source"] = pick("input_tokens")
            result["tokens_output"], result["tokens_output_source"] = pick("output_tokens")
            result["cost_minor"], result["cost_minor_source"] = pick("cost_minor")
            result["cost_currency"] = row["currency"] if result["cost_minor"] is not None else None
            result["memory_bytes"], result["memory_bytes_source"] = pick("memory_bytes")
            return result
        if not explicit:
            return empty
        unknown = set(explicit) - {"tokens_input", "tokens_output", "cost_minor", "cost_currency", "memory_bytes"}
        if unknown:
            raise ConfigurationError(f"unknown explicit usage fields: {sorted(unknown)}")
        result = dict(empty)
        for name in ("tokens_input", "tokens_output", "cost_minor", "memory_bytes"):
            value = _count(explicit.get(name), name)
            result[name], result[name + "_source"] = value, (None if value is None else "EXPLICIT")
        if result["cost_minor"] is not None:
            currency = explicit.get("cost_currency")
            if not isinstance(currency, str) or len(currency) != 3 or not currency.isupper() or not currency.isalpha():
                raise ConfigurationError("explicit cost needs a three-letter upper-case currency code")
            result["cost_currency"] = currency
        if any(result[name + "_source"] == "EXPLICIT" for name in ("tokens_input", "tokens_output", "cost_minor", "memory_bytes")):
            result["explicit_source_note"] = _text(note, "explicit usage source note (say where the measurement came from)", limit=512)
        return result

    @staticmethod
    def _review(connection: Any, decision_id: str | None) -> dict[str, Any]:
        if decision_id is None:
            return {"review_decision_id": None, "review_decision": None, "review_findings_count": None}
        row = connection.execute("SELECT decision,payload_json FROM review_decisions WHERE decision_id=?", (_id(decision_id, "review_decision_id"),)).fetchone()
        if row is None:
            raise ConfigurationError(f"review decision {decision_id!r} is unknown")
        return {"review_decision_id": decision_id, "review_decision": row["decision"], "review_findings_count": len(json.loads(row["payload_json"]).get("findings", []))}

    def record_trial_from_attempt(self, *, trial_id: str, subject_id: str, task_set_id: str, task_digest: str, run_id: str, attempt_id: str,
                                  actor: str, reason: str, usage_observation_id: str | None = None) -> dict[str, Any]:
        """Derive a trial from controller rows of a completed attempt; no provider is contacted."""
        rows = self._read("""SELECT a.attempt_id,a.attempt_number,a.status,a.started_at,a.completed_at,a.verification_json,t.task_id,t.state
                               FROM attempts a JOIN tasks t ON t.task_id=a.task_id WHERE a.attempt_id=?""", (_id(attempt_id, "attempt_id"),))
        if not rows:
            raise ConfigurationError(f"attempt {attempt_id!r} is unknown")
        row = rows[0]
        state = str(row["state"])
        if row["completed_at"] is None and state not in _ACCEPTED_STATES | _REJECTED_STATES:
            raise ConfigurationError(f"attempt {attempt_id!r} is not complete yet (task state {state}); record the trial after it finishes")
        # The outcome comes from controller-owned rows only: the task state and the controller's own verification record.  The worker's
        # result packet (including its "status") is untrusted evidence and never decides it.
        try:
            verification = json.loads(row["verification_json"] or "null")
        except json.JSONDecodeError:
            verification = None
        controller_verified = isinstance(verification, dict) and verification.get("status") == "VERIFIED"
        outcome = "SUCCESS" if state in _ACCEPTED_STATES or (controller_verified and state not in _REJECTED_STATES) else \
            "CANCELED" if state == "CANCELED" else "FAILURE" if state in _REJECTED_STATES else "UNKNOWN"
        accepted = True if state in _ACCEPTED_STATES else False if state in _REJECTED_STATES else None
        wall = None
        if row["started_at"] and row["completed_at"]:
            wall = max(0, int((datetime.fromisoformat(str(row["completed_at"])) - datetime.fromisoformat(str(row["started_at"]))).total_seconds() * 1000))
        # The failure that ended the attempt is the latest decision; "retries" counts earlier attempts the failure policy retried, not human rework attempts.
        failure = self._read("SELECT failure_class FROM retry_decisions WHERE attempt_id=? ORDER BY rowid DESC LIMIT 1", (attempt_id,))
        retried = self._read("SELECT COUNT(DISTINCT d.attempt_id) AS n FROM retry_decisions d JOIN attempts p ON p.attempt_id=d.attempt_id "
                             "WHERE d.task_id=? AND p.attempt_number<? AND d.action='RETRY'", (row["task_id"], int(row["attempt_number"])))
        decision = self._read("SELECT decision_id FROM review_decisions WHERE attempt_id=?", (attempt_id,))
        return self.record_trial(trial_id=trial_id, subject_id=subject_id, task_set_id=task_set_id, task_digest=task_digest, run_id=run_id, outcome=outcome,
                                 accepted=accepted, wall_clock_ms=wall, retries=int(retried[0]["n"]), failure_class=str(failure[0]["failure_class"]) if failure else None,
                                 actor=actor, reason=reason, review_decision_id=str(decision[0]["decision_id"]) if decision else None,
                                 usage_observation_id=usage_observation_id, source="ATTEMPT", attempt_id=attempt_id)

    # --------------------------------------------------------------- annotation
    def record_annotation(self, *, annotation_id: str, trial_id: str, rework_required: bool, rework_minutes: int | None, note: str | None,
                          actor: str, reason: str) -> dict[str, Any]:
        """Human rework observed after the fact.  The trial row is never changed; the latest annotation wins in summaries."""
        if not isinstance(rework_required, bool):
            raise ConfigurationError("rework_required must be true or false")
        rework_minutes = _count(rework_minutes, "rework_minutes")
        if not rework_required and rework_minutes not in (None, 0):
            raise ConfigurationError("rework minutes only make sense when rework was required")
        body = {"kind": "HUMAN_REWORK", "annotation_id": _id(annotation_id, "annotation_id"), "trial_id": _id(trial_id, "trial_id"),
                "rework_required": rework_required, "rework_minutes": rework_minutes, "note": _text(note, "note", limit=2048, nullable=True)}
        columns = {"trial_id": trial_id, "kind": "HUMAN_REWORK", "rework_required": int(rework_required), "rework_minutes": rework_minutes, "note": body["note"]}
        with self._writer().transaction() as connection:
            if connection.execute("SELECT 1 FROM benchmark_trials WHERE trial_id=?", (trial_id,)).fetchone() is None:
                raise ConfigurationError(f"trial {trial_id!r} is unknown")
            return self._append(connection, "benchmark_annotations", "annotation_id", body, {**columns, **self._audit(actor, reason)})

    # ---------------------------------------------------------------- summaries
    def _trials(self, subject_id: str, task_set_id: str | None) -> list[Any]:
        sql = ("SELECT t.*, (SELECT n.rework_required FROM benchmark_annotations n WHERE n.trial_id=t.trial_id ORDER BY n.sequence_id DESC LIMIT 1) AS latest_rework_required,"
               " (SELECT n.rework_minutes FROM benchmark_annotations n WHERE n.trial_id=t.trial_id ORDER BY n.sequence_id DESC LIMIT 1) AS latest_rework_minutes"
               " FROM benchmark_trials t WHERE t.subject_id=?")
        params: tuple[object, ...] = (subject_id,)
        if task_set_id is not None:
            sql += " AND t.task_set_id=?"; params += (task_set_id,)
        return self._read(sql + " ORDER BY t.sequence_id", params)

    def summarize(self, subject_id: str, *, task_set_id: str | None = None) -> dict[str, Any]:
        """Derived on every call from the append-only rows; unreported values are counted as unknown, never as zero."""
        if not self._read("SELECT 1 FROM benchmark_subjects WHERE subject_id=?", (_id(subject_id, "subject_id"),)):
            raise ConfigurationError(f"benchmark subject {subject_id!r} is unknown")
        trials = self._trials(subject_id, task_set_id)

        def stats(values: list[int]) -> dict[str, Any]:
            return {"known": len(values), "unknown": len(trials) - len(values), "sum": sum(values) if values else None,
                    "mean": statistics.fmean(values) if values else None, "median": statistics.median(values) if values else None}
        accepted = [r for r in trials if r["accepted"] == 1]; rejected = [r for r in trials if r["accepted"] == 0]
        decided = len(accepted) + len(rejected)
        annotated = [r for r in trials if r["latest_rework_required"] is not None]
        reviews = [r for r in trials if r["review_decision"] is not None]
        findings = [int(r["review_findings_count"]) for r in reviews]
        return {
            "subject_id": subject_id, "task_set_id": task_set_id, "trials": len(trials),
            "outcomes": dict(Counter(r["outcome"] for r in trials)),
            "acceptance": {"accepted": len(accepted), "rejected": len(rejected), "unknown": len(trials) - decided,
                           "rate": (len(accepted) / decided) if decided else None},
            "wall_clock_ms": stats([int(r["wall_clock_ms"]) for r in trials if r["wall_clock_ms"] is not None]),
            "retries": stats([int(r["retries"]) for r in trials if r["retries"] is not None]),
            "failure_classes": dict(Counter(r["failure_class"] for r in trials if r["failure_class"] is not None)),
            "review": {"reviewed": len(reviews), "unreviewed": len(trials) - len(reviews), "decisions": dict(Counter(r["review_decision"] for r in reviews)),
                       "findings_total": sum(findings) if findings else None, "findings_mean": statistics.fmean(findings) if findings else None},
            "human_rework": {"annotated": len(annotated), "unannotated": len(trials) - len(annotated),
                             "rework_required": sum(1 for r in annotated if r["latest_rework_required"] == 1),
                             "rework_minutes": stats([int(r["latest_rework_minutes"]) for r in annotated if r["latest_rework_minutes"] is not None])},
            "tokens_input": stats([int(r["tokens_input"]) for r in trials if r["tokens_input"] is not None]),
            "tokens_output": stats([int(r["tokens_output"]) for r in trials if r["tokens_output"] is not None]),
            "cost_minor": stats([int(r["cost_minor"]) for r in trials if r["cost_minor"] is not None]),
            "memory_bytes": stats([int(r["memory_bytes"]) for r in trials if r["memory_bytes"] is not None]),
        }

    def compare(self, subject_ids: list[str], *, task_set_id: str | None = None) -> dict[str, Any]:
        """Side-by-side summaries, but only for subjects measured on the identical task set and scorer."""
        if len(set(subject_ids)) < 2:
            raise ConfigurationError("compare needs at least two different subjects")
        bases: dict[str, set[tuple[str, str]]] = {}
        for subject_id in subject_ids:
            if not self._read("SELECT 1 FROM benchmark_subjects WHERE subject_id=?", (_id(subject_id, "subject_id"),)):
                raise ConfigurationError(f"benchmark subject {subject_id!r} is unknown")
            sql = ("SELECT DISTINCT s.task_set_digest,s.scorer_digest FROM benchmark_trials t JOIN benchmark_task_sets s ON s.task_set_id=t.task_set_id AND s.payload_sha256=t.task_set_record_digest"
                   " WHERE t.subject_id=?")
            params: tuple[object, ...] = (subject_id,)
            if task_set_id is not None:
                sql += " AND t.task_set_id=?"; params += (task_set_id,)
            bases[subject_id] = {(r["task_set_digest"], r["scorer_digest"]) for r in self._read(sql, params)}
            if not bases[subject_id]:
                raise ConfigurationError(f"subject {subject_id!r} has no trials{' on that task set' if task_set_id else ''}, so there is nothing to compare")
        distinct = {basis for found in bases.values() for basis in found}
        if len(distinct) != 1:
            detail = "; ".join(f"{sid}: task set {sorted({t[:12] for t, _ in found})}, scorer {sorted({s[:12] for _, s in found})}" for sid, found in sorted(bases.items()))
            raise ConfigurationError("These subjects were not measured on the same task set and scorer, so their results are not comparable "
                                     f"({detail}). Re-run the missing trials against one shared task set and scorer, or compare only subjects that share them.")
        (task_set_digest, scorer_digest), = distinct
        # Same task set is not enough: each subject must have been measured on the same tasks, or a mean over an easier subset
        # would look better than a mean over the full set.
        coverage: dict[str, set[str]] = {}
        for subject_id in subject_ids:
            sql = "SELECT DISTINCT task_digest FROM benchmark_trials WHERE subject_id=?"
            params = (subject_id,)
            if task_set_id is not None:
                sql += " AND task_set_id=?"; params += (task_set_id,)
            coverage[subject_id] = {r["task_digest"] for r in self._read(sql, params)}
        union = set().union(*coverage.values())
        gaps = {sid: len(union - found) for sid, found in coverage.items() if union - found}
        if gaps:
            detail = "; ".join(f"{sid}: {count} of {len(union)} tasks not measured" for sid, count in sorted(gaps.items()))
            raise ConfigurationError("These subjects were measured on different tasks of the task set, so their results are not comparable "
                                     f"({detail}). Record the missing trials, or compare only subjects measured on every task.")
        return {"schema_version": "1.0", "basis": {"task_set_digest": task_set_digest, "scorer_digest": scorer_digest, "tasks_measured": len(union)},
                "subjects": [self.summarize(subject_id, task_set_id=task_set_id) for subject_id in subject_ids]}
