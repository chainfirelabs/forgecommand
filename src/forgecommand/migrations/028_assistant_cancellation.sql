-- Schema 28: append-only process binding and cancellation evidence for
-- controller-owned assistant invocations.  This is deliberately separate
-- from the schema-26 invocation terminal chain: CANCEL_REQUESTED is
-- nonterminal evidence, never an assistant success claim.
CREATE TABLE assistant_process_bindings (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 process_binding_id TEXT NOT NULL UNIQUE,
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
 invocation_id TEXT NOT NULL UNIQUE, invocation_digest TEXT NOT NULL CHECK(invocation_digest NOT GLOB '*[^0-9a-f]*' AND length(invocation_digest)=64),
 adapter_id TEXT NOT NULL, adapter_digest TEXT NOT NULL CHECK(adapter_digest NOT GLOB '*[^0-9a-f]*' AND length(adapter_digest)=64),
 started_event_id TEXT NOT NULL, started_event_digest TEXT NOT NULL CHECK(started_event_digest NOT GLOB '*[^0-9a-f]*' AND length(started_event_digest)=64),
 session_id TEXT NOT NULL UNIQUE, instance_id TEXT NOT NULL UNIQUE,
 pid INTEGER NOT NULL CHECK(pid BETWEEN 1 AND 2147483647),
 boot_id TEXT NOT NULL CHECK(length(boot_id)=36 AND boot_id NOT GLOB '*[^0-9a-f-]*' AND substr(boot_id,9,1)='-' AND substr(boot_id,14,1)='-' AND substr(boot_id,19,1)='-' AND substr(boot_id,24,1)='-'),
 process_start_ticks TEXT NOT NULL CHECK(process_start_ticks NOT GLOB '*[^0-9]*' AND length(process_start_ticks) BETWEEN 1 AND 32),
 process_group_id INTEGER NOT NULL CHECK(process_group_id=pid),
 executable_path TEXT NOT NULL CHECK(substr(executable_path,1,1)='/' AND instr(executable_path,char(0))=0 AND length(CAST(executable_path AS BLOB))<=4096),
 executable_digest TEXT NOT NULL CHECK(executable_digest NOT GLOB '*[^0-9a-f]*' AND length(executable_digest)=64),
 configuration_digest TEXT NOT NULL CHECK(configuration_digest NOT GLOB '*[^0-9a-f]*' AND length(configuration_digest)=64),
 environment_names_digest TEXT NOT NULL CHECK(environment_names_digest NOT GLOB '*[^0-9a-f]*' AND length(environment_names_digest)=64),
 limits_digest TEXT NOT NULL CHECK(limits_digest NOT GLOB '*[^0-9a-f]*' AND length(limits_digest)=64),
 cancellation_policy_digest TEXT NOT NULL CHECK(cancellation_policy_digest NOT GLOB '*[^0-9a-f]*' AND length(cancellation_policy_digest)=64),
 spawned_at TEXT NOT NULL, recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
 FOREIGN KEY(invocation_id,invocation_digest) REFERENCES assistant_invocation_intents(invocation_id,payload_sha256),
 FOREIGN KEY(adapter_id,adapter_digest) REFERENCES assistant_adapter_profiles(adapter_id,payload_sha256),
 FOREIGN KEY(invocation_id,started_event_id,started_event_digest) REFERENCES assistant_invocation_events(invocation_id,event_id,payload_sha256)
);
CREATE UNIQUE INDEX assistant_process_binding_ref_idx ON assistant_process_bindings(process_binding_id,payload_sha256);
CREATE UNIQUE INDEX assistant_process_binding_invocation_ref_idx ON assistant_process_bindings(invocation_id,process_binding_id,payload_sha256);
CREATE TABLE assistant_cancellation_events (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 event_id TEXT NOT NULL UNIQUE, cancellation_id TEXT NOT NULL,
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
 invocation_id TEXT NOT NULL, invocation_digest TEXT NOT NULL CHECK(invocation_digest NOT GLOB '*[^0-9a-f]*' AND length(invocation_digest)=64),
 process_present INTEGER NOT NULL CHECK(process_present IN (0,1)),
 process_binding_id TEXT, process_binding_digest TEXT CHECK(process_binding_digest IS NULL OR (process_binding_digest NOT GLOB '*[^0-9a-f]*' AND length(process_binding_digest)=64)),
 event_type TEXT NOT NULL CHECK(event_type IN ('CANCEL_REQUESTED','STOP_PROVEN','RESULT_WON','UNKNOWN')),
 request_kind TEXT NOT NULL CHECK(request_kind IN ('OPERATOR','TIMEOUT','STDOUT_LIMIT','STDERR_LIMIT','CONTROLLER_ABORT')),
 predecessor_event_id TEXT, predecessor_event_digest TEXT CHECK(predecessor_event_digest IS NULL OR (predecessor_event_digest NOT GLOB '*[^0-9a-f]*' AND length(predecessor_event_digest)=64)),
 pid INTEGER, boot_id TEXT, process_start_ticks TEXT, process_group_id INTEGER,
 cancellation_policy_digest TEXT NOT NULL CHECK(cancellation_policy_digest NOT GLOB '*[^0-9a-f]*' AND length(cancellation_policy_digest)=64),
 signal_stage TEXT CHECK(signal_stage IS NULL OR signal_stage IN ('NONE','TERM','KILL')),
 stop_proven INTEGER CHECK(stop_proven IS NULL OR stop_proven IN (0,1)), exit_code INTEGER,
 assistant_terminal_event_id TEXT, assistant_terminal_event_digest TEXT CHECK(assistant_terminal_event_digest IS NULL OR (assistant_terminal_event_digest NOT GLOB '*[^0-9a-f]*' AND length(assistant_terminal_event_digest)=64)),
 failure_class TEXT, recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
 CHECK((predecessor_event_id IS NULL AND predecessor_event_digest IS NULL) OR (predecessor_event_id IS NOT NULL AND predecessor_event_digest IS NOT NULL)),
 CHECK((assistant_terminal_event_id IS NULL AND assistant_terminal_event_digest IS NULL) OR (assistant_terminal_event_id IS NOT NULL AND assistant_terminal_event_digest IS NOT NULL)),
 CHECK((process_present=0 AND process_binding_id IS NULL AND process_binding_digest IS NULL AND pid IS NULL AND boot_id IS NULL AND process_start_ticks IS NULL AND process_group_id IS NULL) OR (process_present=1 AND process_binding_id IS NOT NULL AND process_binding_digest IS NOT NULL AND pid BETWEEN 1 AND 2147483647 AND boot_id IS NOT NULL AND process_start_ticks IS NOT NULL AND process_group_id=pid)),
 FOREIGN KEY(invocation_id,invocation_digest) REFERENCES assistant_invocation_intents(invocation_id,payload_sha256),
 FOREIGN KEY(process_binding_id,process_binding_digest) REFERENCES assistant_process_bindings(process_binding_id,payload_sha256),
 FOREIGN KEY(cancellation_id,predecessor_event_id,predecessor_event_digest) REFERENCES assistant_cancellation_events(cancellation_id,event_id,payload_sha256),
 FOREIGN KEY(invocation_id,assistant_terminal_event_id,assistant_terminal_event_digest) REFERENCES assistant_invocation_events(invocation_id,event_id,payload_sha256) DEFERRABLE INITIALLY DEFERRED
);
CREATE UNIQUE INDEX assistant_cancellation_event_ref_idx ON assistant_cancellation_events(cancellation_id,event_id,payload_sha256);
CREATE UNIQUE INDEX assistant_cancellation_event_chain_idx ON assistant_cancellation_events(cancellation_id,sequence_id);
CREATE UNIQUE INDEX assistant_cancellation_event_root_idx ON assistant_cancellation_events(invocation_id) WHERE event_type='CANCEL_REQUESTED';
CREATE UNIQUE INDEX assistant_cancellation_event_predecessor_idx ON assistant_cancellation_events(cancellation_id,predecessor_event_id) WHERE predecessor_event_id IS NOT NULL;
CREATE UNIQUE INDEX assistant_cancellation_event_terminal_idx ON assistant_cancellation_events(cancellation_id) WHERE event_type<>'CANCEL_REQUESTED';
CREATE TRIGGER assistant_process_bindings_immutable_update BEFORE UPDATE ON assistant_process_bindings BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER assistant_process_bindings_immutable_delete BEFORE DELETE ON assistant_process_bindings BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER assistant_cancellation_events_immutable_update BEFORE UPDATE ON assistant_cancellation_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER assistant_cancellation_events_immutable_delete BEFORE DELETE ON assistant_cancellation_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER assistant_process_bindings_insert_validate BEFORE INSERT ON assistant_process_bindings BEGIN
 SELECT RAISE(ABORT,'invalid assistant process binding') WHERE NOT EXISTS(SELECT 1 FROM assistant_invocation_events WHERE invocation_id=NEW.invocation_id AND event_id=NEW.started_event_id AND payload_sha256=NEW.started_event_digest AND event_type='STARTED') OR EXISTS(SELECT 1 FROM assistant_invocation_events WHERE invocation_id=NEW.invocation_id AND event_type<>'STARTED') OR NOT EXISTS(SELECT 1 FROM assistant_invocation_intents WHERE invocation_id=NEW.invocation_id AND adapter_id=NEW.adapter_id AND adapter_digest=NEW.adapter_digest AND session_id=NEW.session_id AND instance_id=NEW.instance_id);
END;
CREATE TRIGGER assistant_cancellation_events_chain_insert BEFORE INSERT ON assistant_cancellation_events BEGIN
 SELECT RAISE(ABORT,'invalid assistant cancellation chain') WHERE
 (NEW.event_type='CANCEL_REQUESTED' AND (NEW.predecessor_event_id IS NOT NULL OR NEW.signal_stage IS NOT NULL OR NEW.stop_proven IS NOT NULL OR NEW.exit_code IS NOT NULL OR NEW.assistant_terminal_event_id IS NOT NULL OR NEW.assistant_terminal_event_digest IS NOT NULL OR NEW.failure_class IS NOT NULL OR (NEW.process_present=0 AND NEW.request_kind NOT IN ('OPERATOR','CONTROLLER_ABORT')) OR EXISTS(SELECT 1 FROM assistant_cancellation_events WHERE cancellation_id=NEW.cancellation_id))) OR
 (NEW.event_type<>'CANCEL_REQUESTED' AND (NOT EXISTS(SELECT 1 FROM assistant_cancellation_events r WHERE r.cancellation_id=NEW.cancellation_id AND r.event_id=NEW.predecessor_event_id AND r.payload_sha256=NEW.predecessor_event_digest AND r.event_type='CANCEL_REQUESTED' AND r.invocation_id=NEW.invocation_id AND r.invocation_digest=NEW.invocation_digest AND r.process_present=NEW.process_present AND r.process_binding_id IS NEW.process_binding_id AND r.process_binding_digest IS NEW.process_binding_digest AND r.request_kind=NEW.request_kind AND r.pid IS NEW.pid AND r.boot_id IS NEW.boot_id AND r.process_start_ticks IS NEW.process_start_ticks AND r.process_group_id IS NEW.process_group_id AND r.cancellation_policy_digest=NEW.cancellation_policy_digest) OR EXISTS(SELECT 1 FROM assistant_cancellation_events WHERE cancellation_id=NEW.cancellation_id AND event_type<>'CANCEL_REQUESTED') OR NEW.assistant_terminal_event_id IS NULL OR NEW.assistant_terminal_event_digest IS NULL)) OR
 (NEW.process_present=1 AND NOT EXISTS(SELECT 1 FROM assistant_process_bindings b WHERE b.process_binding_id=NEW.process_binding_id AND b.payload_sha256=NEW.process_binding_digest AND b.invocation_id=NEW.invocation_id AND b.pid=NEW.pid AND b.boot_id=NEW.boot_id AND b.process_start_ticks=NEW.process_start_ticks AND b.process_group_id=NEW.process_group_id)) OR
 (NEW.process_present=0 AND EXISTS(SELECT 1 FROM assistant_process_bindings WHERE invocation_id=NEW.invocation_id)) OR
 (NEW.event_type='STOP_PROVEN' AND NOT EXISTS(SELECT 1 FROM assistant_invocation_events e WHERE e.invocation_id=NEW.invocation_id AND e.event_id=NEW.assistant_terminal_event_id AND e.payload_sha256=NEW.assistant_terminal_event_digest AND NEW.stop_proven=1 AND NEW.signal_stage IN ('NONE','TERM','KILL') AND ((NEW.request_kind='OPERATOR' AND e.event_type='CANCELED' AND e.failure_class='CANCELLATION' AND NEW.failure_class='CANCELLATION') OR (NEW.request_kind='TIMEOUT' AND e.event_type='FAILED' AND e.failure_class='TIMEOUT' AND NEW.failure_class='TIMEOUT') OR (NEW.request_kind IN ('STDOUT_LIMIT','STDERR_LIMIT') AND e.event_type='FAILED' AND e.failure_class='MALFORMED_RESULT' AND NEW.failure_class='MALFORMED_RESULT') OR (NEW.request_kind='CONTROLLER_ABORT' AND e.event_type='FAILED' AND e.failure_class='INTERNAL_CONTROLLER_FAILURE' AND NEW.failure_class='INTERNAL_CONTROLLER_FAILURE')))) OR
 (NEW.event_type='RESULT_WON' AND NOT EXISTS(SELECT 1 FROM assistant_invocation_events e WHERE e.invocation_id=NEW.invocation_id AND e.event_id=NEW.assistant_terminal_event_id AND e.payload_sha256=NEW.assistant_terminal_event_digest AND NEW.stop_proven=1 AND NEW.signal_stage='NONE' AND NEW.failure_class IS NULL AND e.event_type IN ('SUCCEEDED','CLARIFICATION','FAILED','BLOCKED'))) OR
 (NEW.event_type='UNKNOWN' AND NOT EXISTS(SELECT 1 FROM assistant_invocation_events e WHERE e.invocation_id=NEW.invocation_id AND e.event_id=NEW.assistant_terminal_event_id AND e.payload_sha256=NEW.assistant_terminal_event_digest AND NEW.stop_proven IN (0,1) AND NEW.signal_stage IN ('NONE','TERM','KILL') AND NEW.failure_class='UNKNOWN_FAILURE' AND e.event_type='UNKNOWN' AND e.failure_class='UNKNOWN_FAILURE'));
END;
PRAGMA user_version=28;
