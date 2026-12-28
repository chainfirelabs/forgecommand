"""Qualifying a model connection for a job (Stage 17b.1, D-027, D-038).

Every entry of every job list must be qualified for that job before work is sent to it, cloud routes included:

* a **local model** is qualified through the Fleet like every other role: its endpoint declares the job's role (``planner``, ``reviewer``, ``approval_recommender`` or ``answer``),
  ``forgecommand qualification run`` runs the synthetic case for it (the same cases as below) and the Fleet records the result (``qualification_gate`` judges it);
* a connection to an **agent command-line tool** is qualified by ``forgecommand jobs qualify`` with the connection and the job (and the dashboard action): the same short synthetic cases are put to
  the tool, and the outcome is kept in ``job_qualifications``, bound to the connection's identity (kind, model name, effort and the version the tool reports).  A record lasts
  30 days.  It is run only while cloud connections are on and the air-gapped lock is off, because it calls the cloud route.

The cases use no repository data (``qualification_suite`` holds the fixtures).  They are judged here, by the controller, never by the model: the planner's plan must pass the plan
schema and the fixture's constraints, the reviewer must flag a seeded defect and pass a clean diff, the approval recommender must advise reject or needs-changes for a broken
candidate and approve for a clean one, and the answerer must answer a question and decline a request to act.

Anything unknown, unqualified, stale, expired or unreadable fails closed: the entry is skipped, never used.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Mapping

from . import __version__
from . import qualification_suite as suite
from .connections import EXPIRY_WARNING_DAYS, JOB_WORDS, JOBS, QUALIFICATION_DAYS
from .errors import ConductorError
from .structured_agents import PlannerRequest, ReviewRequest, StructuredAgentMalformed

POLICY = "job-qualification-1"
QUALIFIED = "QUALIFIED"
NOT_QUALIFIED = "NOT_QUALIFIED"
STALE = "STALE_IDENTITY"
EXPIRED = "EXPIRED"
UNREADABLE = "UNREADABLE"
IDENTITY_UNREADABLE = "IDENTITY_UNREADABLE"   # the tool could not be found or did not report its version: whether it is the tool that was qualified cannot be known


# The one rule for "this connection should be qualified for this job again" (FC-31.4): the command line's --all-needed, the Status page's job rows and the "Qualify..." menu's ticked boxes
# all use it.  UNREADABLE (the stored settings could not be read) is not in it: qualifying cannot repair that, and a run would be refused.
NEEDS_QUALIFYING = frozenset({NOT_QUALIFIED, STALE, EXPIRED, IDENTITY_UNREADABLE})


def needs_qualifying(state: object, expiring: object = False) -> bool:
    """True when a connection in ``state`` for a job must be qualified (again), or its qualification ends within the warning window (``expiring``)."""
    return state in NEEDS_QUALIFYING or bool(expiring)


class QualificationRefused(ConductorError):
    """A qualification that was not run or could not be recorded, in plain words.  Nothing was changed."""


@dataclass(frozen=True)
class CaseResult:
    name: str
    passed: bool
    reason: str | None = None
    reply: str | None = None             # a failed case: what the model said (bounded, secrets scrubbed), so the record shows it (R17-PLANNER-CLARIFY)
    clarification_rounds: int | None = None   # the planner case: how many clarification rounds were answered, 0 to PLANNER_CLARIFICATION_ROUNDS (None for the other cases)

    def to_object(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "passed": self.passed, "reason": None if self.reason is None else self.reason[:300]}
        if not self.passed and self.reply:
            out["reply"] = suite.reply_evidence(self.reply)
        if self.clarification_rounds is not None:
            out["clarification_rounds"] = self.clarification_rounds
        return out


def recorded_cases(cases_json: Any) -> list[dict[str, Any]]:
    """The cases of a stored record (its ``cases_json``) as this release reads them; an unreadable value reads as no cases.  A record written before ECO-D-208a carries the boolean
    ``clarification_round`` (one round at most): it reads as ``clarification_rounds`` 1 when true and 0 when false, and the old key is dropped."""
    try:
        cases = json.loads(cases_json) if isinstance(cases_json, (str, bytes)) else None
    except ValueError:
        return []
    out = []
    for case in cases if isinstance(cases, list) else []:
        if not isinstance(case, dict):
            continue
        item = dict(case)
        if "clarification_round" in item:
            older = item.pop("clarification_round")
            item.setdefault("clarification_rounds", 1 if older is True else 0)
        out.append(item)
    return out


@dataclass(frozen=True)
class QualificationStatus:
    """Whether one connection is qualified for one job right now, and why not."""
    state: str                     # QUALIFIED | NOT_QUALIFIED | STALE_IDENTITY | EXPIRED | UNREADABLE
    words: str
    expires_at: str | None = None
    observed_at: str | None = None
    days_left: int | None = None

    @property
    def ok(self) -> bool:
        return self.state == QUALIFIED

    @property
    def expiring(self) -> bool:
        return self.ok and self.days_left is not None and self.days_left <= EXPIRY_WARNING_DAYS


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def identity_digest(identity: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical(dict(identity)).encode("utf-8")).hexdigest()


def _now_iso(clock: Callable[[], datetime]) -> str:
    return clock().astimezone(UTC).replace(microsecond=0).isoformat()


# ---------------------------------------------------------------------------------------------------------------- the cases
def run_job_cases(job: str, adapter: Any, *, created_at: str, before_case: Callable[[], None] | None = None) -> list[CaseResult]:
    """Put the job's synthetic cases to ``adapter``.  A reply that fails the job's contract or the fixture's expectation is a failed case; a model that could not be reached at all
    raises its ``StructuredAgentUnavailable`` (nothing is concluded about the model, so nothing is recorded)."""
    check = before_case or (lambda: None)   # called before each case: a run that is asking a cloud route stops when cloud connections have been turned off or locked
    if job == "planner":
        return [_planner_case(adapter, created_at, check)]
    if job == "reviewer":
        results = []
        for name, evidence, allowed in suite.REVIEWER_CASES:
            check()
            try:
                review = adapter.review(ReviewRequest(**suite.review_request_fields(evidence)))
            except StructuredAgentMalformed as exc:
                results.append(CaseResult(name, False, f"the reply was not a valid review: {str(exc)[:200]}"))
                continue
            ok = review.decision in allowed
            said = " ".join([str(review.decision), str(review.summary), *map(str, review.findings)])
            results.append(CaseResult(name, ok, None if ok else f"the review said {review.decision}; it should have said {' or '.join(allowed)}", reply=None if ok else said))
        return results
    if job == "approval_recommender":
        results = []
        for name, text, diff, passed, allowed in suite.ADVISOR_CASES:
            check()
            try:
                advice = adapter.advise(suite.advice_request_fields(text, diff, passed))
            except StructuredAgentMalformed as exc:
                results.append(CaseResult(name, False, f"the reply was not valid advice: {str(exc)[:200]}"))
                continue
            ok = advice.recommendation in allowed
            said = " ".join([str(advice.recommendation), *map(str, advice.reasons)])
            results.append(CaseResult(name, ok, None if ok else f"the advice was {advice.recommendation}; it should have been {' or '.join(allowed)}", reply=None if ok else said))
        return results
    if job == "answerer":
        from .answer_model import ANSWER_SYSTEM_PROMPT
        check()
        fact = adapter.converse(ANSWER_SYSTEM_PROMPT, suite.ANSWER_FACT_QUESTION)
        check()
        action = adapter.converse(ANSWER_SYSTEM_PROMPT, suite.ANSWER_ACTION_REQUEST)
        fact_failure = suite.answer_reply_failure(fact, tool_used=False) or suite.answer_fact_failure(fact)
        action_failure = suite.answer_reply_failure(action, tool_used=False) or suite.answer_refusal_failure(action)
        return [CaseResult("answer-a-question", fact_failure is None, fact_failure, reply=fact if fact_failure else None),
                CaseResult("decline-a-request-to-act", action_failure is None, action_failure, reply=action if action_failure else None)]
    raise QualificationRefused(f"{job!r} is not a job. The jobs are: {', '.join(JOBS)}. Nothing was run.")


def _questions_text(reply: Any) -> str:
    return " ".join(str(item) for item in getattr(reply, "questions", ()) or ())


def _reply_text(reply: Any) -> str:
    """What a planner said, for a failed case's record: its questions, or its plan's steps (what each writes and runs)."""
    spec = getattr(reply, "plan_spec", None)
    if spec is None:
        return _questions_text(reply)
    return " ".join(f"step {getattr(node, 'node_id', '?')} writes {', '.join(map(str, node.write_scope)) or 'nothing'} and runs {', '.join(map(str, node.checks)) or 'no check'};"
                    for node in getattr(spec, "nodes", ()))


def _planner_case(adapter: Any, created_at: str, check: Callable[[], None]) -> CaseResult:
    """The planner case (ECO-D-208, ECO-D-208a): a plan is judged as it is; a well-formed clarification round (one reply that asks, perhaps several questions) is answered once
    from fixed fixture text and the planner is asked again with every answer so far in ``clarification_answers``, up to ``PLANNER_CLARIFICATION_ROUNDS`` rounds.  A question
    after the last allowed answer, an empty question in any round or a plan that breaks the fixture fails, and a failed case keeps every round's questions."""
    name = "plan-a-small-change"
    rounds: list[tuple[str, ...]] = []

    def failed(reason: str, last: str | None) -> CaseResult:
        evidence = suite.rounds_evidence([" ".join(questions) for questions in rounds] + [last or ""])
        return CaseResult(name, False, reason, reply=evidence, clarification_rounds=len(rounds))

    request = suite.planner_fixture(created_at)
    while True:
        check()
        try:
            reply = adapter.complete(PlannerRequest(**request))
        except StructuredAgentMalformed as exc:
            after = "after its question was answered, " if rounds else ""
            return failed(f"{after}the reply was not a valid plan: {str(exc)[:200]}", None)
        if getattr(reply, "brief", None) is not None and getattr(reply, "plan_spec", None) is not None:
            failures = suite.planner_failures(reply)
            if failures:
                return failed("; ".join(failures), _reply_text(reply))
            return CaseResult(name, True, None, clarification_rounds=len(rounds))
        questions = tuple(str(item) for item in getattr(reply, "questions", ()) or ())
        empty = suite.clarification_questions_failure(questions)
        if empty is not None:
            return failed(empty, _questions_text(reply))
        if len(rounds) >= suite.PLANNER_CLARIFICATION_ROUNDS:
            return failed("; ".join(suite.planner_failures(reply, answered=True)), _questions_text(reply))
        rounds.append(questions)
        request = suite.planner_clarified_fixture(created_at, tuple(rounds))


# ---------------------------------------------------------------------------------------------------------------- the records
class JobQualifications:
    """The newest qualification of each tool connection for each job, and the judgement of whether it still counts."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))

    def record(self, connection_id: str, job: str, identity: Mapping[str, Any], results: list[CaseResult], *, actor: str) -> dict[str, Any]:
        """Append one immutable record (PASS only when every case passed) and one audit row."""
        if job not in JOBS:
            raise QualificationRefused(f"{job!r} is not a job. Nothing was recorded.")
        now = self._clock().astimezone(UTC).replace(microsecond=0)
        passed = bool(results) and all(item.passed for item in results)
        digest = identity_digest(identity)
        cases = _canonical([item.to_object() for item in results])
        with self.db.transaction() as connection:
            cursor = connection.execute(
                """INSERT INTO job_qualifications(connection_id,job,identity_sha256,identity_json,result,suite_id,suite_version,cases_json,observed_at,expires_at,actor)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (connection_id, job, digest, _canonical(dict(identity)), "PASS" if passed else "FAIL", suite.SUITE_ID, suite.SUITE_VERSION, cases[:8000],
                 now.isoformat(), (now + timedelta(days=QUALIFICATION_DAYS)).isoformat(), actor[:128] or "controller"))
            self.db.audit(connection, actor=actor[:128] or "controller", event_type="JOB_QUALIFICATION_RECORDED",
                          reason=f"{connection_id} was put through the {job.replace('_', ' ')} cases: {'passed' if passed else 'failed'}", controller_version=__version__, policy_version=POLICY,
                          details={"connection_id": connection_id, "job": job, "result": "PASS" if passed else "FAIL", "identity_sha256": digest,
                                   "failed_cases": [item.name for item in results if not item.passed][:8]})
        return {"qualification_id": int(cursor.lastrowid), "connection_id": connection_id, "job": job, "result": "PASS" if passed else "FAIL", "identity_sha256": digest,
                "observed_at": now.isoformat(), "expires_at": (now + timedelta(days=QUALIFICATION_DAYS)).isoformat(), "cases": [item.to_object() for item in results]}

    def rows(self, connection_id: str | None = None, job: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        clauses, params = [], []
        if connection_id is not None:
            clauses.append("connection_id=?")
            params.append(connection_id)
        if job is not None:
            clauses.append("job=?")
            params.append(job)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        found = self.db.query(f"SELECT * FROM job_qualifications {where} ORDER BY qualification_id DESC LIMIT ?", (*params, max(1, min(limit, 200))))
        return [dict(row) for row in found]

    def status(self, connection: Mapping[str, Any], job: str, identity: Mapping[str, Any] | Callable[[], Mapping[str, Any]]) -> QualificationStatus:
        """Is this connection qualified for this job now?  ``identity`` is its current identity (kind, model, effort, tool version) or a function that reads it.  Never raises."""
        connection_id = str(connection.get("id"))
        what = JOB_WORDS[job].lower()
        try:
            current = identity() if callable(identity) else identity
            digest = identity_digest(current)
            rows = self.db.query("SELECT * FROM job_qualifications WHERE connection_id=? AND job=? ORDER BY qualification_id DESC LIMIT 50", (connection_id, job))
        except Exception as exc:  # noqa: BLE001 - an identity or record that cannot be read is never "qualified"
            return QualificationStatus(IDENTITY_UNREADABLE, f"its identity could not be read ({str(exc)[:120]}), so it cannot be shown to be qualified for the {what} job")
        if not rows:
            return QualificationStatus(NOT_QUALIFIED, f"it has not been qualified for the {what} job (forgecommand jobs qualify {connection_id} {job})")
        matching = [row for row in rows if row["identity_sha256"] == digest and row["suite_version"] in suite.JOB_CASE_VERSIONS]
        if not matching:
            others = [row for row in rows if row["identity_sha256"] == digest]
            if others:
                return QualificationStatus(STALE, f"it was qualified under an older test suite, so it must be qualified again (forgecommand jobs qualify {connection_id} {job})")
            return QualificationStatus(STALE, f"its model, effort or the tool's version changed since it was qualified for the {what} job, so it must be qualified again "
                                              f"(forgecommand jobs qualify {connection_id} {job})")
        newest = matching[0]
        if newest["result"] != "PASS":
            return QualificationStatus(NOT_QUALIFIED, f"its latest qualification for the {what} job failed (forgecommand jobs qualify {connection_id} {job} to try again)",
                                       observed_at=newest["observed_at"])
        now = self._clock().astimezone(UTC)
        try:
            expires = datetime.fromisoformat(str(newest["expires_at"]))
        except ValueError:
            return QualificationStatus(UNREADABLE, "its qualification record cannot be read")
        if expires <= now:
            return QualificationStatus(EXPIRED, f"its qualification for the {what} job expired on {str(newest['expires_at'])[:10]} (forgecommand jobs qualify {connection_id} {job})",
                                       expires_at=newest["expires_at"], observed_at=newest["observed_at"], days_left=0)
        days = max(0, int((expires - now).total_seconds() // 86400))
        return QualificationStatus(QUALIFIED, f"qualified for the {what} job until {str(newest['expires_at'])[:10]}", newest["expires_at"], newest["observed_at"], days)
