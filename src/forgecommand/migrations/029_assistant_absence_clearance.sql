-- Schema 29: append-only restart clearance for an already-terminal UNKNOWN.
-- The original schema-28 cancellation and invocation evidence is immutable;
-- this ledger records only a later, exact, controller-observed ABSENT proof.
CREATE TABLE assistant_absence_clearances (
 sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 clearance_id TEXT NOT NULL UNIQUE,
 payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
 invocation_id TEXT NOT NULL UNIQUE,
 invocation_digest TEXT NOT NULL CHECK(invocation_digest NOT GLOB '*[^0-9a-f]*' AND length(invocation_digest)=64),
 process_binding_id TEXT NOT NULL UNIQUE,
 process_binding_digest TEXT NOT NULL CHECK(process_binding_digest NOT GLOB '*[^0-9a-f]*' AND length(process_binding_digest)=64),
 cancellation_id TEXT NOT NULL UNIQUE,
 cancellation_event_id TEXT NOT NULL UNIQUE,
 cancellation_event_digest TEXT NOT NULL CHECK(cancellation_event_digest NOT GLOB '*[^0-9a-f]*' AND length(cancellation_event_digest)=64),
 assistant_terminal_event_id TEXT NOT NULL UNIQUE,
 assistant_terminal_event_digest TEXT NOT NULL CHECK(assistant_terminal_event_digest NOT GLOB '*[^0-9a-f]*' AND length(assistant_terminal_event_digest)=64),
 pid INTEGER NOT NULL CHECK(pid BETWEEN 1 AND 2147483647),
 boot_id TEXT NOT NULL,
 process_start_ticks TEXT NOT NULL,
 process_group_id INTEGER NOT NULL CHECK(process_group_id=pid),
 executable_path TEXT NOT NULL CHECK(substr(executable_path,1,1)='/' AND instr(executable_path,char(0))=0 AND length(CAST(executable_path AS BLOB))<=4096),
 executable_digest TEXT NOT NULL CHECK(executable_digest NOT GLOB '*[^0-9a-f]*' AND length(executable_digest)=64),
 observation_state TEXT NOT NULL CHECK(observation_state='ABSENT'),
 observation_policy_digest TEXT NOT NULL CHECK(observation_policy_digest NOT GLOB '*[^0-9a-f]*' AND length(observation_policy_digest)=64),
 observed_at TEXT NOT NULL,
 recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
 FOREIGN KEY(invocation_id,invocation_digest) REFERENCES assistant_invocation_intents(invocation_id,payload_sha256),
 FOREIGN KEY(process_binding_id,process_binding_digest) REFERENCES assistant_process_bindings(process_binding_id,payload_sha256),
 FOREIGN KEY(cancellation_id,cancellation_event_id,cancellation_event_digest) REFERENCES assistant_cancellation_events(cancellation_id,event_id,payload_sha256),
 FOREIGN KEY(invocation_id,assistant_terminal_event_id,assistant_terminal_event_digest) REFERENCES assistant_invocation_events(invocation_id,event_id,payload_sha256)
);
CREATE UNIQUE INDEX assistant_absence_clearance_ref_idx ON assistant_absence_clearances(clearance_id,payload_sha256);
CREATE TRIGGER assistant_absence_clearances_immutable_update BEFORE UPDATE ON assistant_absence_clearances BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER assistant_absence_clearances_immutable_delete BEFORE DELETE ON assistant_absence_clearances BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
CREATE TRIGGER assistant_absence_clearances_insert_validate BEFORE INSERT ON assistant_absence_clearances BEGIN
 SELECT RAISE(ABORT,'invalid assistant absence clearance') WHERE
 NOT EXISTS(SELECT 1 FROM assistant_process_bindings b WHERE b.process_binding_id=NEW.process_binding_id AND b.payload_sha256=NEW.process_binding_digest AND b.invocation_id=NEW.invocation_id AND b.invocation_digest=NEW.invocation_digest AND b.pid=NEW.pid AND b.boot_id=NEW.boot_id AND b.process_start_ticks=NEW.process_start_ticks AND b.process_group_id=NEW.process_group_id AND b.executable_path=NEW.executable_path AND b.executable_digest=NEW.executable_digest) OR
 NOT EXISTS(SELECT 1 FROM assistant_cancellation_events c WHERE c.cancellation_id=NEW.cancellation_id AND c.event_id=NEW.cancellation_event_id AND c.payload_sha256=NEW.cancellation_event_digest AND c.invocation_id=NEW.invocation_id AND c.invocation_digest=NEW.invocation_digest AND c.process_binding_id=NEW.process_binding_id AND c.process_binding_digest=NEW.process_binding_digest AND c.event_type='UNKNOWN' AND c.stop_proven=0 AND c.assistant_terminal_event_id=NEW.assistant_terminal_event_id AND c.assistant_terminal_event_digest=NEW.assistant_terminal_event_digest) OR
 NOT EXISTS(SELECT 1 FROM assistant_invocation_events e WHERE e.invocation_id=NEW.invocation_id AND e.event_id=NEW.assistant_terminal_event_id AND e.payload_sha256=NEW.assistant_terminal_event_digest AND e.event_type='UNKNOWN' AND e.failure_class='UNKNOWN_FAILURE');
END;
PRAGMA user_version=29;
