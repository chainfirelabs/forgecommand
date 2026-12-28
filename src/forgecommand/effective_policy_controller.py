"""Controller behavior for effective policies (Stage 11A).

An attempt is prepared under one composed ``EffectivePolicy``.  Its digest is
written to the append-only ``effective_policies`` ledger and onto the attempt,
and every later consequential row for that attempt (retry decision, review
decision, integration job, publication intent) carries the same digest, so a
later configuration change cannot rewrite what the work was judged under.
Attempts that predate schema 37 are adopted the first time a decision needs
their policy.  Unknown or damaged policy fails closed.
"""
from __future__ import annotations

import json
from typing import Any

from .database import utc_now
from .environment_contracts import payload_sha256
from .profiles import INVALID_CODE, EffectivePolicy, OperatingPolicyRefusal, effective_policy_for


class EffectivePolicyMixin:
    def _compose_repository_policy(self, connection: Any, repository_id: str) -> EffectivePolicy:
        """Compose from the live configuration for ``repository_id``'s policy profile; refuses when it cannot be trusted."""
        row = connection.execute("SELECT policy_profile FROM repositories WHERE repository_id=?", (repository_id,)).fetchone()
        if row is None:
            raise OperatingPolicyRefusal(
                INVALID_CODE,
                f"{INVALID_CODE}: repository {repository_id!r} is not registered, so its policy cannot be determined. No new work is claimed for it.",
            )
        return effective_policy_for(self.policy_body, str(row["policy_profile"]))

    def _record_effective_policy(self, connection: Any, effective: EffectivePolicy) -> str:
        """Append the policy to the ledger (a no-op when its digest is already recorded) and return the digest."""
        digest = effective.digest
        payload = effective.payload_json()
        connection.execute(
            """INSERT OR IGNORE INTO effective_policies
               (digest,schema_version,payload_json,repository_profile_id,repository_profile_digest,
                operating_profile_id,operating_profile_digest,security_floor_digest,recorded_at)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            (digest, "1.0", payload, effective.repository_profile_id, effective.repository_profile_digest,
             effective.operating_profile_id, effective.operating_profile_digest, effective.security_floor_digest, utc_now()),
        )
        return digest

    def _load_recorded_effective_policy(self, connection: Any, digest: str) -> EffectivePolicy:
        row = connection.execute("SELECT payload_json FROM effective_policies WHERE digest=?", (digest,)).fetchone()
        if row is None:
            raise OperatingPolicyRefusal(INVALID_CODE, f"{INVALID_CODE}: the effective policy {digest[:12]} recorded for this attempt is missing from the ledger.")
        try:
            payload = json.loads(row["payload_json"])
            if payload_sha256(payload) != digest:
                raise ValueError("digest mismatch")
        except (TypeError, ValueError) as exc:
            raise OperatingPolicyRefusal(INVALID_CODE, f"{INVALID_CODE}: the effective policy {digest[:12]} recorded for this attempt is damaged.") from exc
        return EffectivePolicy.from_payload(payload)

    def _attempt_effective_policy(self, connection: Any, attempt_id: str) -> tuple[EffectivePolicy, str]:
        """The policy an attempt was prepared under; a pre-schema-37 attempt is adopted under today's composition."""
        row = connection.execute(
            "SELECT a.effective_policy_digest digest,t.repository_id repository_id FROM attempts a JOIN tasks t ON t.task_id=a.task_id WHERE a.attempt_id=?",
            (attempt_id,),
        ).fetchone()
        if row is None:
            raise OperatingPolicyRefusal(INVALID_CODE, f"{INVALID_CODE}: attempt {attempt_id!r} is unknown, so its policy cannot be determined.")
        if row["digest"]:
            return self._load_recorded_effective_policy(connection, str(row["digest"])), str(row["digest"])
        effective = self._compose_repository_policy(connection, str(row["repository_id"]))
        digest = self._record_effective_policy(connection, effective)
        connection.execute("UPDATE attempts SET effective_policy_digest=? WHERE attempt_id=? AND effective_policy_digest IS NULL", (digest, attempt_id))
        return effective, digest

    def _attempt_effective_policy_standalone(self, attempt_id: str) -> tuple[EffectivePolicy, str]:
        with self.db.transaction() as connection:
            return self._attempt_effective_policy(connection, attempt_id)

    def _correlation(self, connection: Any, attempt_id: str | None, **extra: Any) -> dict[str, Any]:
        """Identifiers that tie one audit row to its dispatch, lease, machine, runner, capability, and policy.

        Everything derivable from the attempt's own rows is filled in; ``extra`` supplies or overrides the rest.
        Identifiers only: nothing here is free text.
        """
        found: dict[str, Any] = {}
        if attempt_id:
            attempt = connection.execute(
                "SELECT a.dispatch_id,a.effective_policy_digest,t.repository_id FROM attempts a JOIN tasks t ON t.task_id=a.task_id WHERE a.attempt_id=?", (attempt_id,)).fetchone()
            if attempt is not None:
                found.update(dispatch_id=attempt["dispatch_id"], effective_policy_digest=attempt["effective_policy_digest"], project_id=attempt["repository_id"])
            lease = connection.execute("SELECT lease_id,machine_id FROM leases WHERE attempt_id=? ORDER BY rowid DESC LIMIT 1", (attempt_id,)).fetchone()
            if lease is not None:
                found.update(lease_id=lease["lease_id"], machine_id=lease["machine_id"])
            runner = connection.execute("SELECT runner_id FROM runtime_runs WHERE attempt_id=? ORDER BY rowid DESC LIMIT 1", (attempt_id,)).fetchone()
            if runner is not None:
                found["runner_id"] = runner["runner_id"]
            claim = connection.execute("SELECT capability_id,machine_id FROM capability_claims WHERE attempt_id=? ORDER BY rowid DESC LIMIT 1", (attempt_id,)).fetchone()
            if claim is not None:
                found.update(capability_id=claim["capability_id"])
                found.setdefault("machine_id", claim["machine_id"])
        found.update({key: value for key, value in extra.items() if value is not None and key != "retry_decision_id"})
        return {key: value for key, value in found.items() if value is not None}
