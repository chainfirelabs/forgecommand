import copy
import contextlib
import io
import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from forgecommand import __version__, cli
from forgecommand.adapter_contracts import AssistantAdapterProfile, RuntimeAdapterProfile
from forgecommand.adapter_ledger import AdapterEvidenceLedger, _git_sha
from forgecommand.contract_ledger import ContractLedger
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.endpoints import EndpointCatalog
from forgecommand.environment_contracts import (
    EndpointManifest, FleetManifest, QualificationEvent, QualificationRecord,
    payload_sha256,
)
from forgecommand.errors import ConfigurationError
from tests.agent_tool_seam import accepts_any_record
from forgecommand.fleet_lifecycle import FleetLifecycle, _digest
from tests.test_environment_contracts import fleet_body, qualification_body
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()

D = "a" * 64
G = "b" * 40
NOW = "2026-01-01T00:00:00+00:00"

def env(identifier, payload): return {"schema_version":"1.0","object_id":identifier,"payload":payload,"payload_sha256":payload_sha256(payload)}
def assistant():
 p={"adapter_id":"codex-default-v1","adapter_kind":"codex-cli","adapter_protocol":"herdr-structured-assistant-v1","executable":"/opt/codex","endpoint_binding":None,"provider":"openai","model":"model","build":"build","harness_digest":D,"configuration_digest":D,"roles":["planner"],"capabilities":{"structured_output":True,"tools_disabled":True,"read_only":True,"cancellation":True,"offline":False,"usage_reporting":False},"limits":{"timeout_seconds":1,"input_bytes":1,"output_bytes":1,"stderr_bytes":1,"max_concurrency":1},"network_policy":"PROVIDER_REQUIRED","credential_profile_id":None,"qualification_binding":None}; return AssistantAdapterProfile.from_object(env("codex-default-v1",p))
def runtime():
 p={"runtime_adapter_id":"omp-acp-default-v1","adapter_kind":"omp-acp","adapter_protocol":"acp-1","executable":"/opt/omp","executable_digest":D,"build":"omp","configuration_digest":D,"capabilities":{"discovery":True,"readiness":True,"create":True,"deliver":True,"observe":True,"cancel":True,"reconcile":True,"structured_result":True,"usage_reporting":False,"offline":True},"limits":{"message_bytes":1,"file_bytes":1,"attempt_write_bytes":1,"output_bytes":1,"runtime_seconds":1,"max_concurrency":1},"sandbox":"bubblewrap-networkless-v1","command_policy":"beta-2.0-v1","credential_profile_id":None}; return RuntimeAdapterProfile.from_object(env("omp-acp-default-v1",p))

def intent(profile, **changes):
 p={"invocation_id":"invoke-one","adapter_id":"codex-default-v1","adapter_digest":profile.digest,"invocation_kind":"PLANNER","role":"planner","repository_id":"repo-one","base_sha":G,"candidate_sha":None,"evidence_digest":None,"provider":"openai","model":"model","build":"build","harness_digest":D,"configuration_digest":D,"credential_profile_id":None,"effective_limits_digest":payload_sha256({"limits":profile.to_object()["payload"]["limits"]}),"session_id":"session-one","instance_id":"instance-one","request_digest":D,"response_schema_digest":D,"fallback_chain_digest":D,"fallback_from_invocation_id":None,"offline_policy":"ONLINE","idempotency_key":"key-one","recorded_at":NOW,"actor":"op","reason":"x"}; p.update(changes); return p

class AdapterEvidenceLedgerTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.db=Database(Path(self.tmp.name)/"x.db"); self.db.migrate(); self.ledger=AdapterEvidenceLedger(self.db)
 def tearDown(self): self.tmp.cleanup()
 def test_schema26_profiles_replay_conflict_and_immutable(self):
  self.assertGreaterEqual(CURRENT_SCHEMA_VERSION,30); item=assistant(); digest=self.ledger.append_assistant_profile(item,actor="op",reason="test"); self.assertEqual(digest,item.digest); self.assertEqual(self.ledger.append_assistant_profile(item,actor="op",reason="test"),digest)
  with self.assertRaises(Exception):
   with self.db.transaction() as c:c.execute("UPDATE assistant_adapter_profiles SET reason='x'")
  forged=item.to_object(); forged["payload"]["build"]="other"; forged["payload_sha256"]=payload_sha256(forged["payload"])
  with self.assertRaises(ConfigurationError): self.ledger.append_assistant_profile(AssistantAdapterProfile.from_object(forged),actor="op",reason="test")
 def test_git_sha_accepts_only_40_or_64_lowercase_hex(self):
  self.assertEqual(_git_sha(G,"base"),G); self.assertEqual(_git_sha(D,"base"),D)
  with self.assertRaises(ConfigurationError): _git_sha("A"*40,"base")
 def test_intent_event_chain_and_null_usage(self):
  profile=assistant(); self.ledger.append_assistant_profile(profile,actor="op",reason="x")
  self.ledger.append_invocation_intent(intent(profile),actor="op",reason="x")
  started={"event_id":"event-one","invocation_id":"invoke-one","event_type":"STARTED","predecessor_event_id":None,"predecessor_event_digest":None,"output_digest":None,"failure_class":None,"failure_digest":None,"recorded_at":NOW}; digest=self.ledger.append_invocation_event(started,actor="op",reason="x")
  second={"event_id":"event-two","invocation_id":"invoke-one","event_type":"SUCCEEDED","predecessor_event_id":"event-one","predecessor_event_digest":digest,"output_digest":D,"failure_class":None,"failure_digest":None,"recorded_at":NOW}; self.ledger.append_invocation_event(second,actor="op",reason="x")
  bad=copy.deepcopy(second); bad["event_id"]="bad"; bad["predecessor_event_digest"]="b"*64
  with self.assertRaises(Exception): self.ledger.append_invocation_event(bad,actor="op",reason="x")
  usage={"observation_id":"usage-one","invocation_id":"invoke-one","runner_id":None,"source":"ADAPTER_REPORTED","observed_at":NOW,"input_tokens":None,"output_tokens":None,"cached_tokens":None,"latency_ms":None,"cost_minor":None,"currency":None,"memory_bytes":None,"utilization":None,"reason":"unsupported"}; self.ledger.append_usage(usage,actor="op")
  row=self.db.query("SELECT input_tokens,reason FROM adapter_usage_observations")[0]; self.assertIsNone(row["input_tokens"]); self.assertEqual(row["reason"],"unsupported")
  self.assertEqual(self.ledger.replay()["assistant_invocation_events"],2)
 def test_strict_tuple_and_usage_rejection(self):
  profile=assistant(); self.ledger.append_assistant_profile(profile,actor="op",reason="x")
  self.ledger.append_invocation_intent(intent(profile),actor="op",reason="x")
  second=intent(profile,invocation_id="invoke-two",session_id="session-two",instance_id="instance-two",idempotency_key="key-two"); self.ledger.append_invocation_intent(second,actor="op",reason="x")
  reviewer=intent(profile,invocation_id="invoke-review",invocation_kind="REVIEWER",role="reviewer",candidate_sha=G,evidence_digest=D,session_id="session-review",instance_id="instance-review",idempotency_key="key-review")
  with self.assertRaises(ConfigurationError): self.ledger.append_invocation_intent(reviewer,actor="op",reason="x")
  with self.assertRaises(ConfigurationError): self.ledger.append_invocation_intent(intent(profile,provider="other"),actor="op",reason="x")
  with self.assertRaises(ConfigurationError): self.ledger.append_invocation_intent(intent(profile,session_id="bad/id"),actor="op",reason="x")
  bad={"observation_id":"usage-one","invocation_id":"invoke-one","runner_id":None,"source":"PROVIDER_REPORTED","observed_at":"2026-01-01T00:00:00","input_tokens":0,"output_tokens":0,"cached_tokens":0,"latency_ms":0,"cost_minor":0,"currency":"usd","memory_bytes":0,"utilization":1.1,"reason":None}
  with self.assertRaises(ConfigurationError): self.ledger.append_usage(bad,actor="op")
 def test_second_started_is_rejected_before_persistence(self):
  profile=assistant(); self.ledger.append_assistant_profile(profile,actor="op",reason="x"); self.ledger.append_invocation_intent(intent(profile),actor="op",reason="x")
  first={"event_id":"event-one","invocation_id":"invoke-one","event_type":"STARTED","predecessor_event_id":None,"predecessor_event_digest":None,"output_digest":None,"failure_class":None,"failure_digest":None,"recorded_at":NOW}; digest=self.ledger.append_invocation_event(first,actor="op",reason="x")
  second={"event_id":"event-two","invocation_id":"invoke-one","event_type":"STARTED","predecessor_event_id":"event-one","predecessor_event_digest":digest,"output_digest":None,"failure_class":None,"failure_digest":None,"recorded_at":NOW}
  with self.assertRaises(ConfigurationError): self.ledger.append_invocation_event(second,actor="op",reason="x")
  self.assertEqual(self.db.query("SELECT count(*) AS n FROM assistant_invocation_events")[0]["n"],1)
 def test_physical_shape_tamper_fails_closed(self):
  with self.db.transaction() as c: c.execute("DROP INDEX assistant_invocation_event_chain_idx")
  with self.assertRaises(ConfigurationError): self.db.connect()
 def test_event_root_and_predecessor_indexes_prevent_direct_forks(self):
  profile=assistant(); self.ledger.append_assistant_profile(profile,actor="op",reason="x"); self.ledger.append_invocation_intent(intent(profile),actor="op",reason="x")
  first={"event_id":"event-one","invocation_id":"invoke-one","event_type":"STARTED","predecessor_event_id":None,"predecessor_event_digest":None,"output_digest":None,"failure_class":None,"failure_digest":None,"recorded_at":NOW}; digest=self.ledger.append_invocation_event(first,actor="op",reason="x")
  fork=copy.deepcopy(first); fork["event_id"]="event-root-two"; payload=payload_sha256(fork)
  with self.assertRaises(Exception):
   with self.db.transaction() as c: c.execute("INSERT INTO assistant_invocation_events(event_id,invocation_id,payload_sha256,payload_json,event_type,predecessor_event_id,predecessor_event_digest,output_digest,failure_class,failure_digest,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",("event-root-two","invoke-one",payload,__import__("json").dumps(fork,sort_keys=True,separators=(",",":")),"STARTED",None,None,None,None,None,NOW,"op","x"))
  terminal={"event_id":"event-two","invocation_id":"invoke-one","event_type":"SUCCEEDED","predecessor_event_id":"event-one","predecessor_event_digest":digest,"output_digest":D,"failure_class":None,"failure_digest":None,"recorded_at":NOW}; self.ledger.append_invocation_event(terminal,actor="op",reason="x")
  sibling=copy.deepcopy(terminal); sibling["event_id"]="event-three"; payload=payload_sha256(sibling)
  with self.assertRaises(Exception):
   with self.db.transaction() as c: c.execute("INSERT INTO assistant_invocation_events(event_id,invocation_id,payload_sha256,payload_json,event_type,predecessor_event_id,predecessor_event_digest,output_digest,failure_class,failure_digest,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",("event-three","invoke-one",payload,__import__("json").dumps(sibling,sort_keys=True,separators=(",",":")),"SUCCEEDED","event-one",digest,D,None,None,NOW,"op","x"))
 def test_schema25_evidence_unchanged(self):
  before=self.db.query("SELECT payload_json FROM benchmark_targets")
  self.ledger.append_runtime_profile(runtime(),actor="op",reason="x")
  self.assertEqual(before,self.db.query("SELECT payload_json FROM benchmark_targets")); self.assertEqual(self.db.query("PRAGMA foreign_key_check"),[])

 def external_fixture(self):
  """One complete external local binding, assembled only through ledgers."""
  contracts=ContractLedger(self.db,audit=self.db.audit,controller_version=__version__,policy_version="test")
  endpoint_payload={"kind":"EndpointManifest","manifest_id":"adapter-endpoints","endpoints":[{"endpoint_id":"endpoint-one","target":"http://127.0.0.1:8001","adapter":"openai-compatible-v1"}]}
  endpoint_manifest=EndpointManifest.from_object(env("adapter-endpoints",endpoint_payload))
  catalog=EndpointCatalog(self.db); catalog.import_manifest(endpoint_manifest,actor="operator-one",reason="fixture")
  observation=catalog.probe("adapter-endpoints","endpoint-one",actor="operator-one",reason="fixture",observation_id="catalog-one",fetch=lambda *_:b'{"data":[{"id":"example-model-a"}]}',now=lambda:datetime(2026,9,27,tzinfo=UTC))
  fleet=copy.deepcopy(fleet_body()); fleet["payload"]["endpoints"][0]["roles"]=["planner"]; fleet["payload"]["activation_policy"]["required_suites"]=[{"capability_id":"capability-one","role":"planner","suite_id":"quick-suite","suite_version":"1"}]; fleet["payload"]["activation_policy"]["confirmation_required"]=False; fleet["payload"]["endpoints"][0]["catalog_digest"]=observation["catalog"]["catalog_sha256"]; fleet["payload_sha256"]=payload_sha256(fleet["payload"])
  manifest=contracts.append_fleet(FleetManifest.from_object(fleet),actor="operator-one",reason="fixture")
  qualification=copy.deepcopy(qualification_body(manifest.digest)); qualification["payload"]["roles"]=["planner"]; qualification["payload"]["catalog_digest"]=observation["catalog"]["catalog_sha256"]; qualification["payload"]["observed_at"]="2026-09-27T00:00:00+00:00"; qualification["payload"]["expires_at"]="2999-01-01T00:00:00+00:00"; qualification["payload_sha256"]=payload_sha256(qualification["payload"])
  record=contracts.append_qualification(QualificationRecord.from_object(qualification),actor="operator-one",reason="fixture")
  life=FleetLifecycle(self.db,contracts,audit=self.db.audit,controller_version=__version__,policy_version="test",clock=lambda:datetime(2026,9,28,tzinfo=UTC), dispatch_grade=accepts_any_record)
  plan=life.plan_activation(fleet_id="fleet-one",confirmation_ids=["fixture-confirmation"],now=datetime(2026,9,28,tzinfo=UTC)); life.record_confirmation(confirmation_id="fixture-confirmation",confirmation_type="FLEET_ACTIVATION",fleet_id="fleet-one",plan_digest=plan["plan_digest"],deployment_profile_id=plan["deployment_profile_id"],network_posture_digest=_digest(plan["network_posture"]),expires_at="2999-01-01T00:00:00+00:00",actor="operator-one",reason="fixture"); activated=life.activate(event_id="activation-one",plan=plan,confirmation=plan["plan_digest"],actor="operator-one",reason="fixture",now=datetime(2026,9,28,tzinfo=UTC))
  epoch=self.db.query("SELECT sequence_id FROM fleet_activation_events WHERE event_id='activation-one'")[0]["sequence_id"]
  payload={"adapter_id":"local-one","adapter_kind":"openai-compatible-local","adapter_protocol":"herdr-structured-assistant-v1","executable":None,"endpoint_binding":{"manifest_id":endpoint_manifest.envelope.object_id,"manifest_digest":endpoint_manifest.digest,"endpoint_id":"endpoint-one","target_sha256":observation["target_sha256"],"catalog_observation_id":"catalog-one","catalog_observation_digest":self.db.query("SELECT payload_sha256 FROM endpoint_catalog_observations WHERE observation_id='catalog-one'")[0]["payload_sha256"],"model_id":"example-model-a"},"provider":"example-provider","model":"example-model-a","build":"build-1","harness_digest":"b"*64,"configuration_digest":"b"*64,"roles":["planner"],"capabilities":{"structured_output":True,"tools_disabled":True,"read_only":True,"cancellation":True,"offline":True,"usage_reporting":False},"limits":{"timeout_seconds":1,"input_bytes":1,"output_bytes":1,"stderr_bytes":1,"max_concurrency":1},"network_policy":"LOCAL_ONLY","credential_profile_id":None,"qualification_binding":{"fleet_id":"fleet-one","manifest_digest":manifest.digest,"capability_id":"capability-one","activation_event_id":"activation-one","activation_event_digest":activated["payload_sha256"],"activation_epoch":epoch,"qualification_id":"qualification-one","qualification_digest":record.digest,"expires_at":record.envelope.payload["expires_at"]}}
  profile=AssistantAdapterProfile.from_object(env("local-one",payload))
  self.ledger.append_assistant_profile(profile,actor="operator-one",reason="fixture")
  return profile, contracts, life, catalog

 def test_external_binding_replays_and_read_only_list_show_accept_fixture(self):
  profile, *_=self.external_fixture()
  self.assertEqual(self.ledger.replay()["assistant_adapter_profiles"],1)
  # Close and checkpoint the writer before exercising the immutable URI CLI.
  import sqlite3
  with sqlite3.connect(self.db.path) as connection: connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
  for suffix in ("-wal","-shm"): Path(str(self.db.path)+suffix).unlink(missing_ok=True)
  output=io.StringIO()
  with contextlib.redirect_stdout(output): listed=cli.main(["assistant-adapter","list","--database",str(self.db.path)])
  self.assertEqual(listed,0); listed_body=json.loads(output.getvalue()); self.assertEqual(listed_body["items"][0]["id"],profile.envelope.object_id); self.assertIsNone(listed_body["items"][0]["implementation_id"])
  output=io.StringIO()
  with contextlib.redirect_stdout(output): shown=cli.main(["assistant-adapter","show","local-one","--database",str(self.db.path)])
  self.assertEqual(shown,0); shown_body=json.loads(output.getvalue()); self.assertEqual(shown_body["profile"]["payload_sha256"],profile.digest); self.assertIsNone(shown_body["implementation_id"])

 def test_external_binding_negative_replays_fail_closed(self):
  profile, contracts, life, catalog=self.external_fixture()
  def reject(mutator):
   candidate=profile.to_object(); mutator(candidate["payload"]); candidate["payload_sha256"]=payload_sha256(candidate["payload"])
   parsed=AssistantAdapterProfile.from_object(candidate)
   with self.db.transaction(immediate=False) as connection:
    with self.assertRaises(ConfigurationError): self.ledger._validate_assistant_binding(connection,parsed)
  reject(lambda p:p["qualification_binding"].__setitem__("expires_at","2000-01-01T00:00:00+00:00"))
  reject(lambda p:p.__setitem__("provider","other"))
  reject(lambda p:p["qualification_binding"].__setitem__("qualification_id","missing-record"))
  reject(lambda p:p["endpoint_binding"].__setitem__("target_sha256","c"*64))
  event_payload={"event_id":"revoke-one","event_type":"REVOKED","actor":"operator-one","reason":"fixture","record_id":"qualification-one","record_payload_sha256":profile.envelope.payload["qualification_binding"]["qualification_digest"],"occurred_at":"2026-09-28T01:00:00+00:00","successor_record_id":None,"successor_payload_sha256":None}
  contracts.append_event(QualificationEvent.from_object(env("revoke-one",event_payload)),actor="operator-one",reason="fixture")
  with self.db.transaction(immediate=False) as connection:
   with self.assertRaises(ConfigurationError): self.ledger._validate_assistant_binding(connection,profile)

 def test_external_binding_supersession_and_deactivation_invalidate_it(self):
  profile, contracts, life, _=self.external_fixture()
  original=json.loads(self.db.query("SELECT payload_json FROM qualification_records WHERE qualification_id='qualification-one'")[0]["payload_json"])
  replacement=copy.deepcopy(qualification_body(profile.envelope.payload["qualification_binding"]["manifest_digest"])); replacement["object_id"]="qualification-two"; replacement["payload"]["qualification_id"]="qualification-two"; replacement["payload"]["roles"]=["planner"]; replacement["payload"]["catalog_digest"]=original["catalog_digest"]
  replacement["payload"]["observed_at"]="2026-09-27T00:00:00+00:00"; replacement["payload"]["expires_at"]="2999-01-01T00:00:00+00:00"; replacement["payload_sha256"]=payload_sha256(replacement["payload"])
  successor=contracts.append_qualification(QualificationRecord.from_object(replacement),actor="operator-one",reason="fixture")
  superseded={"event_id":"supersede-one","event_type":"SUPERSEDED","actor":"operator-one","reason":"fixture","record_id":"qualification-one","record_payload_sha256":profile.envelope.payload["qualification_binding"]["qualification_digest"],"occurred_at":"2026-09-28T01:00:00+00:00","successor_record_id":"qualification-two","successor_payload_sha256":successor.digest}
  contracts.append_event(QualificationEvent.from_object(env("supersede-one",superseded)),actor="operator-one",reason="fixture")
  with self.db.transaction(immediate=False) as connection:
   with self.assertRaises(ConfigurationError): self.ledger._validate_assistant_binding(connection,profile)

 def test_external_binding_rejects_deactivation_and_noncurrent_head(self):
  profile, _, life, catalog=self.external_fixture()
  life.deactivate(event_id="deactivate-one",fleet_id="fleet-one",actor="operator-one",reason="fixture",now=datetime(2026,9,28,1,tzinfo=UTC))
  with self.db.transaction(immediate=False) as connection:
   with self.assertRaises(ConfigurationError): self.ledger._validate_assistant_binding(connection,profile)

 def test_external_binding_rejects_latest_catalog_model_mismatch(self):
  profile, _, _, catalog=self.external_fixture()
  catalog.probe("adapter-endpoints","endpoint-one",actor="operator-one",reason="newer",observation_id="catalog-two",fetch=lambda *_:b'{"data":[{"id":"other-model"}]}',now=lambda:datetime(2026,9,28,tzinfo=UTC))
  with self.db.transaction(immediate=False) as connection:
   with self.assertRaises(ConfigurationError): self.ledger._validate_assistant_binding(connection,profile)

 def test_external_binding_rejects_qualification_projection_tamper(self):
  profile, _, _, _=self.external_fixture()
  with self.db.transaction() as connection:
   connection.execute("DROP TRIGGER qualification_records_immutable_update")
   connection.execute("UPDATE qualification_records SET result='FAIL' WHERE qualification_id='qualification-one'")
   with self.assertRaises(ConfigurationError): self.ledger._validate_assistant_binding(connection,profile)

 def test_external_binding_rejects_newer_fail(self):
  profile, contracts, _, _=self.external_fixture()
  original=json.loads(self.db.query("SELECT payload_json FROM qualification_records WHERE qualification_id='qualification-one'")[0]["payload_json"])
  newer=copy.deepcopy(original); newer["qualification_id"]="qualification-newer-fail"; newer["result"]="FAIL"; newer["observed_at"]="2026-09-27T01:00:00+00:00"
  contracts.append_qualification(QualificationRecord.from_object(env("qualification-newer-fail",newer)),actor="operator-one",reason="fixture")
  with self.db.transaction(immediate=False) as connection:
   with self.assertRaises(ConfigurationError): self.ledger._validate_assistant_binding(connection,profile)

 def test_external_binding_rejects_tied_pass_fail(self):
  # A separate durable fixture leaves no insertion-order tie-breaker between
  # an equal-time PASS and FAIL for the exact same capability-role-suite key.
  profile, contracts, _, _=self.external_fixture()
  original=json.loads(self.db.query("SELECT payload_json FROM qualification_records WHERE qualification_id='qualification-one'")[0]["payload_json"])
  tied=copy.deepcopy(original); tied["qualification_id"]="qualification-tied-fail"; tied["result"]="FAIL"
  contracts.append_qualification(QualificationRecord.from_object(env("qualification-tied-fail",tied)),actor="operator-one",reason="fixture")
  with self.db.transaction(immediate=False) as connection:
   with self.assertRaises(ConfigurationError): self.ledger._validate_assistant_binding(connection,profile)
