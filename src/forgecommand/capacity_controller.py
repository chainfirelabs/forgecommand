"""Controller behavior for hierarchical capacity and permanent machine loss (Stage 9B)."""
from __future__ import annotations

import json
from typing import Any

from . import __version__
from .capacity import (
    GROUP, POLICY_FILE, CapacityRefusal, PolicyLoad, active_policy, check_claim, current_group_members, load_policy_file, make_vector, usage_report, vector_from_claim,
)
from .policy_store import CAPACITY, activation_source
from .database import utc_now
from .errors import ConductorError, ConfigurationError
from .profiles import INVALID_CODE, PARALLELISM_POOL_ID, EffectivePolicy, OperatingPolicyRefusal, denied, overlay_pools
from .machines import LOCAL_MACHINE_ID, _recording_text, load_machine_snapshot
from .states import TaskState, can_transition


class CapacityMixin:
    # ------------------------------------------------------------- activation
    def _sync_capacity_policy(self, *, actor: str = "controller") -> dict[str, Any]:
        """Record the capacity document's digest in the append-only ledger when it changed (the controller's current version; the file only when nothing is stored yet)."""
        try:
            stored = self._policy_document(CAPACITY)
        except ConfigurationError:
            stored = None
        if stored is None or stored.version == 0:
            # Nothing is stored (the capacity file could not be used when the controller first started): the file is judged as before, so an unusable one keeps refusing new claims.
            loaded = load_policy_file(self.settings.root)
        else:
            body = stored.document
            file_exists = self.settings.root.joinpath(*POLICY_FILE).exists()
            loaded = PolicyLoad("VALID", stored.digest, body, (("capacity policy file validated" if file_exists else "no capacity policy file; built-in default (no pools)") if stored.source == "first-start"
                                                              else f"capacity policy version {stored.version} recorded in the controller"), activation_source(stored, file_exists=file_exists))
        # Unchanged is the overwhelmingly common case (this runs for every claim): decide it with a plain read and take the
        # write lock only to record a change.  The transaction below re-reads the head, so a concurrent writer is still honoured.
        head = self.db.query("SELECT policy_digest,state FROM capacity_policy_activations ORDER BY sequence_id DESC LIMIT 1")
        if head and head[0]["policy_digest"] == loaded.digest and head[0]["state"] == loaded.state:
            return {"state": loaded.state, "digest": loaded.digest, "recorded": False}
        with self.db.transaction() as connection:
            last = connection.execute(
                "SELECT policy_digest,state FROM capacity_policy_activations ORDER BY sequence_id DESC LIMIT 1"
            ).fetchone()
            if last is not None and last["policy_digest"] == loaded.digest and last["state"] == loaded.state:
                return {"state": loaded.state, "digest": loaded.digest, "recorded": False}
            connection.execute(
                "INSERT INTO capacity_policy_activations(policy_digest,state,payload_json,source,reason,activated_at,activated_by) VALUES(?,?,?,?,?,?,?)",
                (loaded.digest, loaded.state, json.dumps(loaded.body, sort_keys=True) if loaded.body is not None else None,
                 loaded.source, loaded.reason, utc_now(), actor),
            )
            self.db.audit(
                connection, actor=actor, event_type="CAPACITY_POLICY_ACTIVATED" if loaded.state == "VALID" else "CAPACITY_POLICY_REJECTED",
                reason=loaded.reason, controller_version=__version__, policy_version=self.policy.version,
                details={"policy_digest": loaded.digest, "state": loaded.state, "source": loaded.source,
                         "effect": "pools enforced for new claims" if loaded.state == "VALID" else "new claims refused until the policy is fixed"},
            )
        return {"state": loaded.state, "digest": loaded.digest, "recorded": True}

    # -------------------------------------------------------------- admission
    def _capacity_vector(self, connection: Any, capability_id: str, task_id: str, slots: int, demand: dict[str, int]) -> dict[str, Any]:
        """Dimension vector from controller rows only; anything not derivable is unknown (None)."""
        cap = connection.execute("SELECT * FROM worker_capabilities WHERE capability_id=?", (capability_id,)).fetchone()
        task = connection.execute("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        node = connection.execute("SELECT task_type FROM plan_nodes WHERE task_id=?", (task_id,)).fetchone()
        machine_id = str(cap["machine_id"]) if cap is not None else None
        snapshot = load_machine_snapshot(connection, machine_id) if machine_id else None
        machine = snapshot.machine if snapshot is not None else None
        provider = None
        if cap is not None:
            try:
                provider = self.settings.find_endpoint(str(json.loads(cap["evidence_json"] or "{}").get("inference_endpoint_id")))[0].provider      # retired still resolves (FC-47e3)
            except Exception:  # unknown endpoint, damaged evidence: the value is simply unknown
                provider = None
        repository = str(task["repository_id"]) if task is not None else None

        def quantity(value: Any) -> str | None:
            return None if value is None else str(value)

        dimensions = {
            "global": "all", "machine": machine_id, "runtime": None if cap is None else str(cap["runtime_adapter"]),
            "provider": provider, "model": None if cap is None else str(cap["model_identity"]),
            "repository": repository, "project": repository, "task_class": None if node is None else str(node["task_type"]),
            "trust_zone": None if machine is None else machine.trust_zone, "network_zone": None if machine is None else machine.network_zone,
            "cost_class": None if cap is None else str(cap["cost_rank"]),
            "cpu": quantity(None if machine is None else machine.cpu_cores),
            "memory": quantity(None if machine is None else machine.memory_mib),
            "gpu": quantity(None if machine is None else machine.gpu_count),
        }
        return make_vector(dimensions, slots=slots, demand=demand)

    def _capacity_admission(
        self, connection: Any, *, capability_id: str, task_id: str, attempt_id: str, slots: int, demand: dict[str, int] | None = None,
    ) -> tuple[str, str]:
        """Shared by every claim path, inside the claim transaction.

        Returns ``(vector_json, policy_digest)`` to store on the claim, or raises
        ``capacity_pool_exhausted:<pool_id>`` / ``capacity_policy_invalid``.
        """
        policy, digest = active_policy(connection)
        vector = self._capacity_vector(connection, capability_id, task_id, slots, demand or {})
        # The operating profile can only tighten: its allowlists are checked against this claim's own
        # dimension vector and its pools are added to the capacity policy's pools.  An invalid or unknown
        # policy refuses here, exactly like an invalid capacity policy.
        task = connection.execute("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if task is None:
            raise OperatingPolicyRefusal(INVALID_CODE, f"{INVALID_CODE}: task {task_id!r} is unknown, so its operating policy cannot be determined and no claim is made.")
        effective = self._compose_repository_policy(connection, str(task["repository_id"]))
        refusal = effective.allowlist_refusal(vector["dimensions"])
        if refusal:
            raise denied(refusal)
        self._enforce_dispatch_policy(effective, str(task["repository_id"]))
        policy = overlay_pools(policy, effective)
        parallelism = effective.parallelism_pool(str(task["repository_id"]))
        if parallelism is not None:
            # FR-05 restricted_parallelism: one active claim per repository, expressed as an ordinary capacity pool so usage is
            # derived from the same ACTIVE claims.  A clash with an operator pool of the same id refuses rather than shadows.
            if any(existing["pool_id"] == PARALLELISM_POOL_ID for existing in policy["pools"]):
                raise OperatingPolicyRefusal(INVALID_CODE, f"{INVALID_CODE}: the capacity policy already uses the reserved pool id {PARALLELISM_POOL_ID!r}. No new work is claimed; rename that pool.")
            policy = {**policy, "pools": [*policy["pools"], parallelism]}
        rows = connection.execute(
            "SELECT slots,machine_id,dimension_vector_json FROM capability_claims WHERE state='ACTIVE' AND attempt_id<>?", (attempt_id,),
        ).fetchall()
        try:
            # A pool on a group counts its members as they are now (the group ledger is read inside this claim's transaction), so a membership change takes effect at the next claim.
            members = current_group_members(connection) if any(GROUP in pool["selector"] for pool in policy["pools"]) else None
            check_claim(policy, vector, [vector_from_claim(row) for row in rows], members)
        except CapacityRefusal as exc:
            if not exc.code.endswith(":" + PARALLELISM_POOL_ID):
                raise
            raise CapacityRefusal(
                exc.code,
                f"{exc.code}: the policy profile {effective.repository_profile_id!r} restricts parallelism, so only one task may hold a claim "
                f"on repository {task['repository_id']!r} at a time. Wait for the running work to finish; nothing was claimed or started.",
            ) from exc
        return json.dumps(vector, sort_keys=True), digest

    def _enforce_dispatch_policy(self, effective: EffectivePolicy, repository_id: str) -> None:
        """Dispatch-time policy gates that are not capacity: ``simulation_required`` (FR-05).  Raises before anything is claimed."""
        try:
            strategy: str | None = self.registry.get(repository_id).integration_strategy
        except Exception:  # an unknown repository has an unknown strategy, which never satisfies a simulation requirement
            strategy = None
        reason = effective.simulation_refusal(shadow=self.settings.rollout_mode == "SHADOW", integration_strategy=strategy)
        if reason:
            raise OperatingPolicyRefusal(
                "simulation_required",
                f"simulation_required: {reason}. No claim was made and nothing was started; existing work is unaffected.",
            )

    def _task_capacity_demand(self, connection: Any, task_id: str) -> dict[str, int]:
        from .capabilities import CapabilityRequirement
        # FR-24: a missing or damaged requirement means the demand is UNKNOWN (None), never zero; pools that limit cpu, memory, or gpu
        # then follow their own on_unknown rule (refuse by default).
        unknown = {"cpu": None, "memory": None, "gpu": None}
        row = connection.execute("SELECT capability_requirement_json FROM plan_nodes WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            return unknown
        try:
            return CapabilityRequirement.from_body(json.loads(row["capability_requirement_json"])).capacity_demand()
        except Exception:
            return unknown

    # ------------------------------------------------------------------ report
    def capacity_report(self) -> dict[str, Any]:
        with self.db.transaction(immediate=False) as connection:
            return usage_report(connection)

    # --------------------------------------------------- permanent machine loss
    def abandon_machine(self, machine_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        """Operator declares a machine permanently lost: release its held capacity, hand its work to a human.

        The remote copy is never contacted or released.  The controller records
        that it will not wait for the machine again; nothing is accepted.
        """
        actor, reason = _recording_text(actor, "actor", limit=128), _recording_text(reason, "reason")
        if machine_id == LOCAL_MACHINE_ID or not isinstance(machine_id, str) or not machine_id:
            raise ConductorError("the controller host cannot be abandoned; `abandon` applies to imported remote machines only")
        released: list[str] = []
        moved: list[str] = []
        canceled: list[str] = []
        with self.db.transaction() as connection:
            known = load_machine_snapshot(connection, machine_id) is not None or connection.execute(
                "SELECT 1 FROM capability_claims WHERE machine_id=? LIMIT 1", (machine_id,),
            ).fetchone() is not None
            if not known:
                raise ConductorError(f"machine {machine_id!r} is not known to this controller; nothing was changed")
            claims = connection.execute(
                "SELECT claim_id,attempt_id,task_id FROM capability_claims WHERE machine_id=? AND state='ACTIVE' ORDER BY claim_id", (machine_id,),
            ).fetchall()
            leases = connection.execute(
                "SELECT lease_id,attempt_id,task_id,worker_id FROM leases WHERE machine_id=? AND state IN ('ACTIVE','SUSPENDED') ORDER BY lease_id", (machine_id,),
            ).fetchall()
            now = utc_now()
            for claim in claims:
                connection.execute("UPDATE capability_claims SET state='RELEASED',released_at=? WHERE claim_id=?", (now, claim["claim_id"]))
                released.append(str(claim["claim_id"]))
            for lease in leases:
                connection.execute("UPDATE leases SET state='RELEASED' WHERE lease_id=?", (lease["lease_id"],))
                connection.execute("UPDATE workers SET state='MACHINE_ABANDONED',last_seen=? WHERE worker_id=?", (now, lease["worker_id"]))
                connection.execute(
                    "UPDATE attempts SET status='MACHINE_ABANDONED',completed_at=? WHERE attempt_id=? AND result_packet_json IS NULL",
                    (now, lease["attempt_id"]),
                )
                task = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (lease["task_id"],)).fetchone()
                if task is not None and task["state"] == TaskState.CANCEL_REQUESTED:
                    # FR-32: the operator already asked to stop this work and the machine will never answer, so the
                    # cancellation completes here.  Leaving CANCEL_REQUESTED would strand it: the remote cancel can
                    # only finish on machine proof, and the lease that carried it was just released.
                    connection.execute("UPDATE attempts SET status='CANCELED' WHERE attempt_id=? AND status='MACHINE_ABANDONED'", (lease["attempt_id"],))
                    self._record_direct_task_transition(
                        connection, task_id=str(lease["task_id"]), repository_id=str(task["repository_id"]),
                        attempt_id=str(lease["attempt_id"]), source=TaskState.CANCEL_REQUESTED, target=TaskState.CANCELED,
                        reason=f"machine {machine_id} was declared permanently lost; the requested cancellation is complete: {reason}",
                    )
                    canceled.append(str(lease["task_id"]))
                elif task is not None and can_transition(task["state"], TaskState.HUMAN_APPROVAL_REQUIRED) and task["state"] in {
                    TaskState.RECONCILE_PENDING, TaskState.LEASED, TaskState.RUNNING, TaskState.RESULT_PENDING,
                }:
                    self._record_direct_task_transition(
                        connection, task_id=str(lease["task_id"]), repository_id=str(task["repository_id"]),
                        attempt_id=str(lease["attempt_id"]), source=TaskState(task["state"]), target=TaskState.HUMAN_APPROVAL_REQUIRED,
                        reason=f"machine {machine_id} was declared permanently lost: {reason}",
                    )
                    moved.append(str(lease["task_id"]))
            if claims or leases:
                self.db.audit(
                    connection, actor=actor, event_type="MACHINE_ABANDONED", reason=reason,
                    controller_version=__version__, policy_version=self.policy.version,
                    details={"machine_id": machine_id, "released_claims": released, "tasks_for_human_review": moved,
                             "cancellations_completed": canceled, "remote_contacted": False, "work_accepted": False},
                    correlation={"machine_id": machine_id, "outcome_class": "ESCALATED" if moved else "CANCELED"},
                )
        return {
            "machine_id": machine_id, "released_claims": released, "tasks_for_human_review": moved,
            "canceled_tasks": canceled, "idempotent": not (released or moved or canceled), "capacity": "released" if released else "nothing was held",
        }
