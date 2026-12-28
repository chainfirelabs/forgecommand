-- Schema 44: neutral capability tiers (D-026).  The mutable worker_capabilities registry named its tiers luna < sol < terra, which
-- leaked development-workforce names into the runtime.  The tiers are now basic < standard < advanced (luna = basic, sol = standard,
-- terra = advanced).  The table is rebuilt so the column default becomes 'advanced' and the column gains a CHECK that accepts both
-- spellings (a restored older backup or an older writer is never refused); every existing row is rewritten to the new name and every
-- other column is copied unchanged.  Rows here are controller-refreshed configuration facts, not evidence: no immutable ledger,
-- Fleet manifest, qualification record, activation event or plan node is read or changed, and none is rewritten.
--
-- The migration runner disables foreign-key enforcement before this transaction (the pragma cannot change inside one), the verifier
-- compares the copy against a pre-migration snapshot and runs PRAGMA foreign_key_check before commit, and the runner re-enables
-- enforcement.  The plan_nodes and capability_claims references to worker_capabilities(capability_id) keep resolving by name.
CREATE TABLE worker_capabilities_v44 (
  capability_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  runtime_adapter TEXT NOT NULL,
  model_identity TEXT NOT NULL,
  model_roles_json TEXT NOT NULL,
  availability TEXT NOT NULL,
  dispatchable INTEGER NOT NULL CHECK(dispatchable IN (0,1)),
  slot_count INTEGER NOT NULL CHECK(slot_count >= 0),
  context_capacity INTEGER,
  tool_permissions_json TEXT NOT NULL,
  repository_access_json TEXT NOT NULL,
  max_risk TEXT NOT NULL,
  current_load INTEGER NOT NULL CHECK(current_load >= 0),
  cost_rank INTEGER NOT NULL CHECK(cost_rank >= 0),
  reliability_successes INTEGER NOT NULL DEFAULT 0 CHECK(reliability_successes >= 0),
  reliability_failures INTEGER NOT NULL DEFAULT 0 CHECK(reliability_failures >= 0),
  observed_at TEXT NOT NULL,
  stale_after TEXT NOT NULL,
  evidence_json TEXT NOT NULL,
  capability_tier TEXT NOT NULL DEFAULT 'advanced' CHECK(capability_tier IN ('basic','standard','advanced','luna','sol','terra')),
  machine_id TEXT NOT NULL DEFAULT 'local'
);
INSERT INTO worker_capabilities_v44(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,context_capacity,tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,reliability_successes,reliability_failures,observed_at,stale_after,evidence_json,capability_tier,machine_id)
  SELECT capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,context_capacity,tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,reliability_successes,reliability_failures,observed_at,stale_after,evidence_json,
         CASE capability_tier WHEN 'luna' THEN 'basic' WHEN 'sol' THEN 'standard' WHEN 'terra' THEN 'advanced' ELSE capability_tier END,
         machine_id
  FROM worker_capabilities ORDER BY rowid;
DROP TABLE worker_capabilities;
ALTER TABLE worker_capabilities_v44 RENAME TO worker_capabilities;
CREATE INDEX worker_capabilities_available_idx ON worker_capabilities(availability, dispatchable, stale_after);
PRAGMA user_version=44;
