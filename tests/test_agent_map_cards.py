"""FC-33.3 (D-109): the Agent Map as cards, the disconnected rule, the Controller card and schema 1.1.

Server side (pure ``build`` over written-out records, then the real route over HTTP): the decision table of ``docs/agent-map-api.md`` section 6.5, one fixture for each row; schema 1.0 is byte-for-byte the
answer it has always been and is validated against the unchanged v1 schema; 1.1 is asked for with ``?schema=1.1`` and validated against ``schemas/agent-map-v1.1.schema.json``.

Page side (the real ``agent-map.js`` under node against a fake page, plus pure functions the page exports): every node kind is a card with a measured rectangle; edges end on that rectangle from every
direction and at several zoom levels; the status line wraps to two lines and then ends in an ellipsis; saved positions that would overlap are separated (S4); disconnected agents are hidden by default with a
count that is always shown, a stub and a toggle (S5); the Controller card is fixed, read-only and shows what the safety bar shows (S3, S6); the triangle is on attempts only (S8); no model or vendor
name is on a card.  Without node the page scenarios skip.
"""
from __future__ import annotations

import copy
import json
import re
import sqlite3
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jsonschema

from forgecommand import agent_map
from tests import fast_fixtures
from tests.test_admin_pages import run_node
from tests.test_agent_map import NOW, SCHEMA as SCHEMA_V1, made, records
from tests.test_agent_map_page import ANON, FIXTURE, MAP_NODE, page_elements
from tests.test_agent_map_route import MapWorld, ROUTE
from tests.test_status_pages import SHELL_DOM
from tests.composed_pages import page_text

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "src" / "forgecommand" / "templates"
SCHEMA_V11 = json.loads((ROOT / "schemas" / "agent-map-v1.1.schema.json").read_text(encoding="utf-8"))
VALIDATOR_V12 = jsonschema.Draft202012Validator(json.loads((ROOT / "schemas" / "agent-map-v1.2.schema.json").read_text(encoding="utf-8")))
VALIDATOR_V1 = jsonschema.Draft202012Validator(SCHEMA_V1)
VALIDATOR_V11 = jsonschema.Draft202012Validator(SCHEMA_V11)
DOC = (ROOT / "docs" / "agent-map-api.md").read_text(encoding="utf-8")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# =========================================================================================================== the server: schema 1.0 and 1.1
def stamp(seconds_ago: float) -> str:
    return (NOW - timedelta(seconds=seconds_ago)).isoformat(timespec="seconds")


def silent_records(*, contact: str | None, state: str = "APPROVED", busy: bool = False, stale_after: str | None = None, observed_at: str | None = None, availability: str = "AVAILABLE") -> dict:
    """The fixture of ``test_agent_map.records`` with one machine (``machine-1``) and one capability (``cap-1``) whose liveness evidence is the given one; ``busy`` keeps the live attempt on both."""
    data = copy.deepcopy(records())
    data["machines"][0].update(last_contact_at=contact, state=state)
    data["capabilities"][0].update(availability=availability)
    if stale_after is not None:
        data["capabilities"][0]["stale_after"] = stale_after
    if observed_at is not None:
        data["capabilities"][0]["observed_at"] = observed_at
    if not busy:
        data["attempts"] = []
    return data


def condition_of(answer: dict, node_id: str) -> str:
    return next(node for node in answer["nodes"] if node["id"] == node_id)["condition"]


def build_11(data: dict) -> dict:
    answer = agent_map.build(data, __import__("forgecommand.visibility", fromlist=["FULL"]).FULL, now=NOW, schema="1.1")
    VALIDATOR_V11.validate(answer)
    return answer


class DecisionTableTests(unittest.TestCase):
    """One fixture for each row of the decision table (docs/agent-map-api.md, section 6.5)."""

    def machine(self, contact: str | None, **more: object) -> str:
        return condition_of(build_11(silent_records(contact=contact, **more)), "machine:machine-1")   # type: ignore[arg-type]

    def capability(self, **more: object) -> str:
        return condition_of(build_11(silent_records(contact=stamp(1), **more)), "capability:cap-1")   # type: ignore[arg-type]

    def test_the_bound_and_the_allowance_are_what_the_document_says(self) -> None:
        self.assertEqual(60, agent_map.DISCONNECTED_AFTER_SECONDS)       # (three heartbeats of 15 seconds, and never less than a minute)
        self.assertEqual(60, agent_map.CLOCK_SKEW_SECONDS)
        self.assertIn("**60 seconds**", DOC)

    def test_m1_a_machine_heard_from_recently_is_not_disconnected(self) -> None:
        self.assertEqual("IDLE", self.machine(stamp(10)))

    def test_m2_exactly_at_the_bound_is_not_disconnected(self) -> None:
        self.assertEqual("IDLE", self.machine(stamp(60)))

    def test_m3_one_second_past_the_bound_is_disconnected(self) -> None:
        self.assertEqual("DISCONNECTED", self.machine(stamp(61)))

    def test_m4_a_machine_never_heard_from_is_unavailable_and_shown(self) -> None:
        self.assertEqual("UNAVAILABLE", self.machine(None))
        self.assertEqual("UNAVAILABLE", self.machine(""))

    def test_m5_a_contact_time_that_is_not_a_time_is_unavailable(self) -> None:
        for bad in ("yesterday", "2026-13-45T99:00:00", "0"):
            with self.subTest(bad=bad):
                self.assertEqual("UNAVAILABLE", self.machine(bad))

    def test_m6_a_contact_time_in_the_future_beyond_the_allowance_is_unavailable(self) -> None:
        self.assertEqual("UNAVAILABLE", self.machine((NOW + timedelta(seconds=61)).isoformat(timespec="seconds")))
        self.assertEqual("UNAVAILABLE", self.machine((NOW + timedelta(days=3)).isoformat(timespec="seconds")))

    def test_m7_a_contact_time_in_the_future_within_the_allowance_counts_as_just_now(self) -> None:
        self.assertEqual("IDLE", self.machine((NOW + timedelta(seconds=60)).isoformat(timespec="seconds")))
        self.assertEqual("IDLE", self.machine((NOW + timedelta(seconds=5)).isoformat(timespec="seconds")))

    def test_m8_disconnected_wins_over_active_and_the_attempt_keeps_its_own_condition(self) -> None:
        answer = build_11(silent_records(contact=stamp(600), busy=True))
        self.assertEqual("DISCONNECTED", condition_of(answer, "machine:machine-1"))
        self.assertEqual("RUNNING", condition_of(answer, "attempt:att-1"))
        self.assertEqual("ACTIVE_AGENT", condition_of(build_11(silent_records(contact=stamp(5), busy=True)), "machine:machine-1"))

    def test_p10_02_a_disconnected_or_unavailable_agent_with_live_work_says_so_and_an_idle_one_does_not(self) -> None:
        answer = build_11(silent_records(contact=stamp(600), busy=True, stale_after=stamp(30), observed_at=stamp(3600)))
        nodes = {node["id"]: node for node in answer["nodes"]}
        self.assertEqual(("DISCONNECTED", agent_map.DISCONNECTED_WORDS["machine"] + agent_map.DEPENDED_ON_WORDS), (nodes["machine:machine-1"]["condition"], nodes["machine:machine-1"]["condition_words"]))
        self.assertEqual(("DISCONNECTED", agent_map.DISCONNECTED_WORDS["capability"] + agent_map.DEPENDED_ON_WORDS), (nodes["capability:cap-1"]["condition"], nodes["capability:cap-1"]["condition_words"]))
        unavailable = {node["id"]: node for node in build_11(silent_records(contact=None, busy=True))["nodes"]}["machine:machine-1"]      # (no contact on record: UNAVAILABLE, and in use)
        self.assertEqual("UNAVAILABLE", unavailable["condition"])
        self.assertTrue(unavailable["condition_words"].endswith(agent_map.DEPENDED_ON_WORDS))
        idle = {node["id"]: node for node in build_11(silent_records(contact=stamp(600)))["nodes"]}["machine:machine-1"]
        self.assertEqual(("DISCONNECTED", agent_map.DISCONNECTED_WORDS["machine"]), (idle["condition"], idle["condition_words"]))
        self.assertNotIn(agent_map.DEPENDED_ON_WORDS, json.dumps(made(silent_records(contact=stamp(600), busy=True))))      # (schema 1.0 is unchanged)

    def test_m9_a_machine_that_is_not_approved_is_decided_as_before(self) -> None:
        for state in ("QUARANTINED", "REFUSED", "REVOKED"):
            for contact in (stamp(5), stamp(600), None):
                with self.subTest(state=state, contact=contact):
                    answer = build_11(silent_records(contact=contact, state=state, busy=True))
                    nodes = {node["id"]: node for node in answer["nodes"]}
                    if "machine:machine-1" in nodes:      # (a machine that is not approved is on the map only where an attempt on the map ran on it)
                        self.assertEqual("UNAVAILABLE", nodes["machine:machine-1"]["condition"])

    def test_c1_a_capability_past_its_check_is_disconnected_whatever_its_availability(self) -> None:
        for availability in ("AVAILABLE", "UNAVAILABLE"):
            with self.subTest(availability=availability):
                self.assertEqual("DISCONNECTED", self.capability(stale_after=stamp(1), observed_at=stamp(3600), availability=availability))

    def test_c2_a_capability_whose_check_expires_exactly_now_is_not_disconnected(self) -> None:
        self.assertEqual("IDLE", self.capability(stale_after=stamp(0), observed_at=stamp(3600)))
        self.assertEqual("UNAVAILABLE", self.capability(stale_after=stamp(0), observed_at=stamp(3600), availability="UNAVAILABLE"))

    def test_c3_a_capability_with_no_usable_check_time_is_unavailable_and_shown(self) -> None:
        self.assertEqual("UNAVAILABLE", self.capability(stale_after="not a time"))
        self.assertEqual("UNAVAILABLE", self.capability(stale_after=""))
        self.assertEqual("UNAVAILABLE", self.capability(observed_at="not a time"))
        self.assertEqual("UNAVAILABLE", self.capability(observed_at=stamp(10), stale_after=stamp(3600)))     # (observed after its own expiry: not believable)

    def test_c4_a_fresh_available_capability_is_idle_and_c5_a_fresh_unavailable_one_is_unavailable(self) -> None:
        future = (NOW + timedelta(hours=1)).isoformat(timespec="seconds")
        self.assertEqual("IDLE", self.capability(stale_after=future, observed_at=stamp(5)))
        self.assertEqual("UNAVAILABLE", self.capability(stale_after=future, observed_at=stamp(5), availability="UNAVAILABLE"))

    def test_c6_a_disconnected_capability_with_a_live_attempt_is_disconnected(self) -> None:
        answer = build_11({**silent_records(contact=stamp(1), busy=True, stale_after=stamp(30), observed_at=stamp(3600))})
        self.assertEqual("DISCONNECTED", condition_of(answer, "capability:cap-1"))
        self.assertEqual("RUNNING", condition_of(answer, "attempt:att-1"))

    def test_k1_a_job_connection_is_never_disconnected(self) -> None:
        answer = build_11(silent_records(contact=stamp(9999), stale_after=stamp(9999), observed_at=stamp(99999)))
        for node in answer["nodes"]:
            if node["kind"] == "connection":
                self.assertIn(node["condition"], {"IDLE", "UNAVAILABLE"}, node["id"])

    def test_only_agents_and_machines_are_ever_disconnected_and_state_and_words_stay_as_they_were(self) -> None:
        answer = build_11(silent_records(contact=stamp(600), stale_after=stamp(30), observed_at=stamp(3600)))
        disconnected = [node for node in answer["nodes"] if node.get("condition") == "DISCONNECTED"]
        self.assertEqual({"capability", "machine"}, {node["kind"] for node in disconnected})
        by_kind = {node["kind"]: node for node in disconnected}
        self.assertEqual(("STALE", "Not checked recently"), (by_kind["capability"]["state"], by_kind["capability"]["words"]))
        self.assertEqual(("APPROVED", "An approved machine"), (by_kind["machine"]["state"], by_kind["machine"]["words"]))
        self.assertEqual(agent_map.DISCONNECTED_WORDS["machine"], by_kind["machine"]["condition_words"])


class SchemaVersionTests(unittest.TestCase):
    """V1: schema 1.0 is exactly what it always was; 1.1 differs only by DISCONNECTED."""

    def silent(self) -> dict:
        return silent_records(contact=stamp(600), busy=True, stale_after=stamp(30), observed_at=stamp(3600))

    def test_the_default_answer_is_schema_1_0_has_no_disconnected_and_matches_the_unchanged_v1_schema(self) -> None:
        answer = made(self.silent())      # (``made`` validates against the v1 schema)
        self.assertEqual("1.0", answer["schema_version"])
        VALIDATOR_V1.validate(answer)
        self.assertNotIn("DISCONNECTED", json.dumps(answer))
        nodes = {node["id"]: node for node in answer["nodes"]}
        self.assertEqual("ACTIVE_AGENT", nodes["machine:machine-1"]["condition"])           # (as before: a silent machine with an attempt is in use)
        self.assertEqual("UNAVAILABLE", nodes["capability:cap-1"]["condition"])            # (as before: past its check is not available)
        self.assertEqual(json.dumps(answer, sort_keys=True), json.dumps(made(self.silent(), schema="1.0"), sort_keys=True))

    def test_the_v1_schema_is_closed_and_unchanged_by_this_package(self) -> None:
        text = (ROOT / "schemas" / "agent-map-v1.schema.json").read_text(encoding="utf-8")
        self.assertNotIn("DISCONNECTED", text)
        self.assertEqual("1.0", SCHEMA_V1["properties"]["schema_version"]["const"])
        self.assertEqual(list(agent_map.CONDITIONS), SCHEMA_V1["$defs"]["node"]["properties"]["condition"]["enum"])
        with self.assertRaises(jsonschema.ValidationError):      # (a 1.1 answer that has DISCONNECTED is not a valid 1.0 answer: the reason 1.0 is served unless asked)
            VALIDATOR_V1.validate(build_11(self.silent()))

    def test_schema_1_1_differs_from_1_0_by_the_condition_alone(self) -> None:
        old, new = SCHEMA_V1, SCHEMA_V11
        self.assertEqual("1.1", new["properties"]["schema_version"]["const"])
        self.assertEqual(list(agent_map.CONDITIONS_1_1), new["$defs"]["node"]["properties"]["condition"]["enum"])
        self.assertEqual(set(agent_map.CONDITIONS) | {"DISCONNECTED"}, set(agent_map.CONDITIONS_1_1))
        self.assertEqual(["IDLE", "ACTIVE_AGENT", "UNAVAILABLE", "DISCONNECTED", "UNKNOWN"], list(agent_map.CONDITIONS_1_1[-5:]))
        scrub = lambda value: json.dumps({key: item for key, item in value.items() if key not in ("$id", "title")}, sort_keys=True)   # noqa: E731
        stripped_old = json.loads(scrub(old)); stripped_new = json.loads(scrub(new))      # noqa: E702
        for schema, version in ((stripped_old, "1.0"), (stripped_new, "1.1")):
            schema["properties"]["schema_version"]["const"] = "x"
            schema["$defs"]["node"]["properties"]["condition"] = {"enum": sorted(schema["$defs"]["node"]["properties"]["condition"]["enum"] if version == "1.0" else [item for item in schema["$defs"]["node"]["properties"]["condition"]["enum"] if item != "DISCONNECTED"])}
        self.assertEqual(stripped_old, stripped_new)         # (nothing else changed: no new field, no new kind)

    def test_the_two_copies_of_the_1_1_schema_are_byte_identical_and_the_1_1_answer_validates(self) -> None:
        self.assertEqual((ROOT / "schemas" / "agent-map-v1.1.schema.json").read_bytes(), (ROOT / "src" / "forgecommand" / "schemas" / "agent-map-v1.1.schema.json").read_bytes())
        answer = build_11(self.silent())
        self.assertEqual("1.1", answer["schema_version"])
        self.assertEqual({"capability:cap-1", "machine:machine-1"}, {node["id"] for node in answer["nodes"] if node.get("condition") == "DISCONNECTED"})

    def test_everything_but_the_condition_is_the_same_in_both_versions(self) -> None:
        old, new = made(self.silent()), build_11(self.silent())
        self.assertEqual(old["counts"], new["counts"])                       # (the counts, the truncation and the edges: a hidden agent still counts)
        self.assertEqual((old["truncated"], old["edges"]), (new["truncated"], new["edges"]))
        for before, after in zip(old["nodes"], new["nodes"]):
            self.assertEqual({key: value for key, value in before.items() if key not in ("condition", "condition_words")},
                             {key: value for key, value in after.items() if key not in ("condition", "condition_words")})

    def test_a_bad_schema_is_refused_in_plain_words_and_the_other_options_still_work_with_it(self) -> None:
        self.assertEqual("1.0", agent_map.parse_schema({}))
        self.assertEqual("1.1", agent_map.parse_schema({"schema": "1.1"}))
        for bad in ("2.0", "1", "", "1.1 ", "latest"):
            with self.subTest(bad=bad), self.assertRaises(agent_map.AgentMapInvalid) as caught:
                agent_map.parse_schema({"schema": bad})
            self.assertIn("schema must be one of 1.0, 1.1", str(caught.exception))
        agent_map.parse_query({"schema": "1.1", "filter": "current"}, NOW)       # (the other parser accepts the option too)
        with self.assertRaises(agent_map.AgentMapInvalid):
            agent_map.build(records(), None, now=NOW, schema="9.9")


class RouteTests(MapWorld):
    """The real route over HTTP: the default answer is 1.0, ``?schema=1.1`` is 1.1, each validated against its own schema, and the loader's data gives the rule's results."""

    def seed_agents(self) -> None:
        now = datetime.now(UTC)
        with closing(sqlite3.connect(self.db.path)) as connection:
            for name, ago in (("machine-quiet", 5), ("machine-silent", 600)):
                connection.execute("INSERT INTO machine_identities(machine_id,kind,state,qualification,enrolled_at,state_changed_at,approval_json,last_contact_at) VALUES(?,'SSH','APPROVED','PASSED',?,?,'{}',?)",
                                   (name, "2026-10-01T00:00:00+00:00", "2026-10-01T00:00:00+00:00", (now - timedelta(seconds=ago)).isoformat(timespec="seconds")))
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,qualification,enrolled_at,state_changed_at,approval_json) VALUES('machine-new','SSH','APPROVED','PASSED','2026-10-01T00:00:00+00:00','2026-10-01T00:00:00+00:00','{}')")
            for name, observed, stale in (("cap-fresh", 5, -3600), ("cap-expired", 7200, 3600)):
                connection.execute("INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,tool_permissions_json,"
                                   "repository_access_json,max_risk,current_load,cost_rank,observed_at,stale_after,evidence_json,machine_id) VALUES(?,'1.0','example-adapter','example-model-b','[]','AVAILABLE',1,1,'[]','[]','LOW',0,1,?,?,'{}','machine-quiet')",
                                   (name, (now - timedelta(seconds=observed)).isoformat(timespec="seconds"), (now - timedelta(seconds=stale)).isoformat(timespec="seconds")))
            connection.commit()

    def ask_version(self, query: str = "") -> dict:
        status, _headers, body = self.get(ROUTE + query, self.people["alex-phone"])
        self.assertEqual(200, status, body)
        return body

    def test_without_the_option_the_answer_is_1_0_with_no_disconnected_and_matches_the_v1_schema(self) -> None:
        self.seed_agents()
        for query in ("", "?schema=1.0", "?filter=current"):
            with self.subTest(query=query):
                body = self.ask_version(query)
                VALIDATOR_V1.validate(body)
                self.assertEqual("1.0", body["schema_version"])
                self.assertNotIn("DISCONNECTED", json.dumps(body))

    def test_with_the_option_the_answer_is_1_1_and_the_silent_agents_are_disconnected(self) -> None:
        self.seed_agents()
        body = self.ask_version("?schema=1.1")
        VALIDATOR_V11.validate(body)
        self.assertEqual("1.1", body["schema_version"])
        nodes = {node["id"]: node for node in body["nodes"]}
        self.assertEqual("DISCONNECTED", nodes["machine:machine-silent"]["condition"])
        self.assertIn(nodes["machine:machine-quiet"]["condition"], {"IDLE", "ACTIVE_AGENT"})
        self.assertEqual("UNAVAILABLE", nodes["machine:machine-new"]["condition"])         # (never heard from: shown as not available, never hidden)
        self.assertEqual("DISCONNECTED", nodes["capability:cap-expired"]["condition"])
        self.assertIn(nodes["capability:cap-fresh"]["condition"], {"IDLE", "ACTIVE_AGENT"})
        old = self.ask_version()
        self.assertEqual(old["counts"], body["counts"])           # (the same nodes and edges in both)
        before = {item["condition"] for item in old["nodes"] if item["kind"] in {"machine", "capability"}}
        self.assertTrue(before and before <= {"IDLE", "ACTIVE_AGENT", "UNAVAILABLE"}, before)      # (1.0: the same agents, never DISCONNECTED)

    def test_schema_1_2_is_asked_for_by_name_validates_against_its_own_schema_and_1_3_is_refused(self) -> None:
        self.seed_agents()
        body = self.ask_version("?schema=1.2")
        VALIDATOR_V12.validate(body)
        self.assertEqual("1.2", body["schema_version"])
        self.assertEqual("DISCONNECTED", {node["id"]: node for node in body["nodes"]}["machine:machine-silent"]["condition"])      # (1.2 is 1.1 plus NO_ACTIVITY)
        for query in ("", "?schema=1.1"):
            self.assertNotIn("NO_ACTIVITY", json.dumps(self.ask_version(query)))
        status, _headers, body = self.get(ROUTE + "?schema=1.3", self.people["alex-phone"])
        self.assertEqual(400, status)
        self.assertIn("schema must be one of 1.0, 1.1, 1.2", body["message"])
        self.assertEqual((ROOT / "schemas" / "agent-map-v1.2.schema.json").read_bytes(), (ROOT / "src" / "forgecommand" / "schemas" / "agent-map-v1.2.schema.json").read_bytes())

    def test_other_options_work_with_the_schema_and_a_bad_schema_is_a_400_in_plain_words(self) -> None:
        self.seed_agents()
        VALIDATOR_V11.validate(self.ask_version("?schema=1.1&filter=history&since=" + (datetime.now(UTC) - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")))
        status, _headers, body = self.get(ROUTE + "?schema=2.0", self.people["alex-phone"])
        self.assertEqual(400, status)
        self.assertIn("schema must be one of 1.0, 1.1", body["message"])
        status, _headers, body = self.get(ROUTE + "?schema=1.1&schema=1.0", self.people["alex-phone"])
        self.assertEqual(400, status)
        self.assertNotEqual("1.1", body.get("schema_version"))      # (a repeated option is refused before the map is read, as for every option)


# =========================================================================================================== the page
CARDS = MAP_NODE + r"""
const L=()=>W.AgentMapLayout;
const S=()=>L().state();
const rectOf=id=>{const s=S(),p=s.pos[id],z=new Map(s.size).get(id);return {x0:p.x-z.w/2,y0:p.y-z.h/2,x1:p.x+z.w/2,y1:p.y+z.h/2,w:z.w,h:z.h};};
const ctlRect=()=>{const c=S().controller;return c?{x0:c.x-c.w/2,y0:c.y-c.h/2,x1:c.x+c.w/2,y1:c.y+c.h/2}:null;};
const seg=d=>{const m=/^M(-?[\d.]+) (-?[\d.]+) L(-?[\d.]+) (-?[\d.]+)$/.exec(d||'');return m?m.slice(1).map(Number):null;};
const near=(a,b)=>Math.abs(a-b)<=0.11;
const onRect=(x,y,r)=>{const inX=x>=r.x0-0.11&&x<=r.x1+0.11,inY=y>=r.y0-0.11&&y<=r.y1+0.11;return inX&&inY&&(near(x,r.x0)||near(x,r.x1)||near(y,r.y0)||near(y,r.y1));};
const insideStrict=(x,y,r)=>x>r.x0+0.2&&x<r.x1-0.2&&y>r.y0+0.2&&y<r.y1-0.2;
const nodeId=n=>{const s=S();return s.shown.find(id=>{const p=s.pos[id];const m=/translate\(([-0-9.]+) ([-0-9.]+)\)/.exec(n.attrs.transform||'');return m&&Number(m[1])===p.x&&Number(m[2])===p.y;});};
const mapEdges=()=>all(ids['map-edges'],n=>n.tag==='path'&&classes(n).includes('map-edge')&&!classes(n).includes('map-edge-stub'));
const ctlLines=()=>all(ids['map-controller-lines'],n=>n.tag==='path');
const stubPaths=()=>all(ids['map-edges'],n=>n.tag==='path'&&classes(n).includes('map-edge-stub'));
const rectsOverlap=(a,b,gap)=>a.x0<b.x1+gap&&b.x0<a.x1+gap&&a.y0<b.y1+gap&&b.y0<a.y1+gap;
const ctl=()=>all(ids['map-controller'],n=>classes(n).includes('map-controller'))[0];
const ctlWords=()=>all(ctl(),x=>x.className==='map-words').map(x=>x.textContent).join(' ');
const HEALTH={value:null,callbacks:[]};
SHELL.health=()=>HEALTH.value;SHELL.onHealth=cb=>{HEALTH.callbacks.push(cb);};
HEALTH.failed=false;HEALTH.failCallbacks=[];SHELL.healthFailed=()=>HEALTH.failed;SHELL.onHealthFailure=cb=>{HEALTH.failCallbacks.push(cb);};
const setHealth=value=>{HEALTH.failed=false;HEALTH.value=value;HEALTH.callbacks.forEach(cb=>cb());};
const failRead=()=>{HEALTH.failed=true;HEALTH.failCallbacks.forEach(cb=>cb());};
const OK_HEALTH={level:'ok',headline:'All checks passed',rows:[{area:'controller',facts:{rollout_mode:'SHADOW'}}],switches:{paused:false,workers_drain:false,emergency_stop:false}};
const clone=o=>JSON.parse(JSON.stringify(o));
const nodeOf=(a,id)=>a.nodes.find(n=>n.id===id);
"""


def cards(case: unittest.TestCase, body: str, answer: dict | None = None) -> dict:
    """Run the real ``agent-map.js`` under node against a fake page and ``answer`` (default: the documented fixture); ``body`` is JavaScript that fills ``out``."""
    script = CARDS.replace("%PAGE%", json.dumps(page_elements())).replace("%FIXTURE%", json.dumps(answer if answer is not None else FIXTURE))
    return run_node(case, script + "\n(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});", "agent-map.js")


def disconnected_fixture(*, live: bool = False) -> dict:
    """The documented answer with the capability and the machine disconnected (as schema 1.1 sends them).  By default no live work depends on them (P10-02): the attempt on them has finished and
    the hidden task's shape, which the controller links to an agent only while its attempt is live, is not linked.  ``live=True`` keeps the running attempt and the shape's links."""
    answer = copy.deepcopy(FIXTURE)
    for node in answer["nodes"]:
        if node["id"] in ("capability:cap-1", "machine:machine-1"):
            node["condition"], node["condition_words"] = "DISCONNECTED", "Disconnected: the controller has not heard from it recently" + (agent_map.DEPENDED_ON_WORDS if live else "")
        if node["id"] == "attempt:att-1" and not live:
            node["state"], node["condition"] = "SUCCEEDED", "DONE"
    if not live:
        answer["edges"] = [edge for edge in answer["edges"] if not (edge["from"] == "hidden:1" and edge["kind"] in ("runs_on", "uses"))]
    return answer


class CardTests(unittest.TestCase):
    def test_every_node_kind_is_a_240_wide_card_with_an_icon_a_name_a_neutral_subtitle_and_a_status_line(self) -> None:
        seen = cards(self, """
          boot(ROUTES());await sleep(60);
          const rows=nodes().map(n=>{
            const discs=all(n,x=>x.className==='map-disc');
            return {kind:classes(n).find(c=>c.startsWith('kind-')),anon:classes(n).includes('map-anon'),rects:discs.map(d=>d.tag),w:Number(discs[0].attrs.width),h:Number(discs[0].attrs.height),rx:discs[0].attrs.rx,
              icons:all(n,x=>x.className==='map-icon').length,label:texts(n),sub:all(n,x=>x.className==='map-sub').map(x=>x.textContent),
              name:all(n,x=>(x.className||'').startsWith('map-label')).map(x=>x.textContent),words:all(n,x=>x.className==='map-words').map(x=>x.textContent),
              glyphs:all(n,x=>x.className==='map-state-badge').length,circlesAsDisc:all(n,x=>x.tag==='circle'&&x.className==='map-disc').length,
              touch:null,aria:n.attrs['aria-label'],cls:classes(n)};});
          out.rows=rows;out.subs=L().SUBTITLES;out.kindWords=L().KIND_WORDS;out.w=L().CARD_W;
        """)
        kinds = {row["kind"] for row in seen["rows"]}
        self.assertEqual({f"kind-{kind}" for kind in ("connection", "capability", "machine", "request", "plan", "task", "work_set", "attempt")}, kinds)
        self.assertEqual(set(seen["subs"]), set(seen["kindWords"]))          # (a subtitle for every kind, in neutral words)
        for row in seen["rows"]:
            with self.subTest(kind=row["kind"], anon=row["anon"]):
                self.assertEqual(["rect"], row["rects"])                       # (.map-disc is the card's outline: a rect, never a disc)
                self.assertEqual(0, row["circlesAsDisc"])
                self.assertIn("map-node", row["cls"])
                if row["anon"]:
                    self.assertEqual(seen["w"] - 50, row["w"])                # (a plain smaller card: 190 wide, no icon, no subtitle)
                    self.assertEqual((0, []), (row["icons"], row["sub"]))
                else:
                    self.assertEqual((240, 1), (row["w"], row["icons"]))
                    self.assertEqual([seen["subs"][row["kind"].removeprefix("kind-")]], row["sub"])
                    self.assertEqual("12", row["rx"])
                    self.assertEqual(1, len(row["name"]))
                self.assertGreaterEqual(row["h"], 53 if row["anon"] else 88)

    def test_a_card_keeps_the_classes_the_transform_and_the_properties_the_page_has_always_had(self) -> None:
        seen = cards(self, "boot(ROUTES());await sleep(60);out.t=nodes().map(n=>n.attrs.transform);out.cls=nodes().map(classes);out.touch=0;")
        for transform in seen["t"]:
            self.assertRegex(transform, r"^translate\(-?[0-9.]+ -?[0-9.]+\)$")
        for classes in seen["cls"]:
            self.assertTrue(any(name.startswith("kind-") for name in classes))
        css = (TEMPLATES / "agent-map.css").read_text(encoding="utf-8")
        self.assertIn("touch-action:none", css)
        for name in ("--cond-colour", "--cond-width", "--cond-dash", "--cond-fill", "--cond-text"):
            self.assertIn(name, css)
        self.assertIn(".map-node[class*=cond-] .map-disc", css)

    def test_the_status_line_is_text_and_wraps_to_two_lines_then_ends_in_an_ellipsis_with_the_full_words_kept(self) -> None:
        answer = copy.deepcopy(FIXTURE)
        long = "Blocked: " + "the reason is long and goes on and on, " * 10
        nodeof = next(node for node in answer["nodes"] if node["id"] == "task:T-a")
        nodeof["condition"], nodeof["condition_words"] = "BLOCKED", long
        short = next(node for node in answer["nodes"] if node["id"] == "task:T-b")
        short["condition_words"] = "Waiting for a worker to take it up now"
        seen = cards(self, """
          boot(ROUTES({'/api/v1/agent-map':FIX}));await sleep(60);
          const geo=id=>{const g=new Map(S().size).get(id);return g;};
          const lines=id=>{const n=nodes().find(x=>nodeId(x)===id);return all(n,x=>x.className==='map-words').map(t=>t.textContent);};
          out.long=lines('task:T-a');out.longGeo=geo('task:T-a');out.longAria=nodes().find(x=>nodeId(x)==='task:T-a').attrs['aria-label'];
          out.mid=lines('task:T-b');out.midGeo=geo('task:T-b');out.one=lines('task:T-c');out.oneGeo=geo('task:T-c');out.simple=lines('attempt:att-1');out.simpleGeo=geo('attempt:att-1');
        """, answer)
        self.assertEqual(2, len(seen["long"]))
        self.assertTrue(seen["long"][1].endswith("…"), seen["long"])
        self.assertEqual((240, 103), (seen["longGeo"]["w"], seen["longGeo"]["h"]))        # (a second line adds one line of height, and no more)
        self.assertIn(long, seen["longAria"])                                             # (the full words are in the name the screen reader says)
        self.assertEqual(2, len(seen["mid"]))
        self.assertFalse(seen["mid"][1].endswith("…"))
        self.assertEqual(1, len(seen["simple"]))
        self.assertEqual((240, 88), (seen["simpleGeo"]["w"], seen["simpleGeo"]["h"]))

    def test_a_status_with_no_condition_has_no_icon_and_the_state_icon_is_the_conditions_glyph(self) -> None:
        seen = cards(self, """
          boot(ROUTES());await sleep(60);
          const plan=nodes().find(n=>nodeId(n)==='plan:plan-1'),task=nodes().find(n=>nodeId(n)==='task:T-a');
          out.plan={badge:all(plan,x=>x.className==='map-state-badge').length,words:all(plan,x=>x.className==='map-words').map(x=>x.attrs.x)};
          out.task={badge:all(task,x=>x.className==='map-state-badge').map(b=>texts(b).join('')),words:all(task,x=>x.className==='map-words').map(x=>x.attrs.x)};
        """)
        self.assertEqual(0, seen["plan"]["badge"])
        self.assertEqual(["-72"], seen["plan"]["words"])                   # (starts at the subtitle's own left edge: -120 + 48)
        self.assertEqual((["▶"], ["-52"]), (seen["task"]["badge"], seen["task"]["words"]))

    def test_the_hidden_task_card_is_smaller_and_has_one_rectangle_and_no_icon_and_no_link(self) -> None:
        seen = cards(self, """
          boot(ROUTES());await sleep(60);
          const h=nodes().find(n=>classes(n).includes('map-anon'));
          out.rects=all(h,n=>n.tag==='rect').length;out.icons=all(h,n=>n.className==='map-icon').length;out.links=all(h,n=>n.tag==='a').length;
          out.names=all(h,n=>(n.className||'').startsWith('map-label')).map(n=>n.textContent);out.size=new Map(S().size).get(nodeId(h));
        """)
        self.assertEqual((1, 0, 0), (seen["rects"], seen["icons"], seen["links"]))
        self.assertEqual(ANON, " ".join(seen["names"]))             # (the whole label, in at most two lines)
        self.assertLess(seen["size"]["w"], 240)

    def test_the_triangle_is_on_attempt_cards_only_and_never_on_blocked_or_needs_a_person(self) -> None:
        answer = copy.deepcopy(FIXTURE)
        for name, condition in (("task:T-a", "NEEDS_PERSON"), ("task:T-c", "BLOCKED")):
            nodeof = next(node for node in answer["nodes"] if node["id"] == name)
            nodeof["condition"], nodeof["condition_words"] = condition, "Waiting for a person to decide"
        seen = cards(self, """
          boot(ROUTES({'/api/v1/agent-map':FIX}));await sleep(60);
          const triangle=x=>x.tag==='path'&&/M-4 -7l10 7l-10 7z/.test(x.attrs.d||'');
          out.rows=nodes().map(n=>({kind:classes(n).find(c=>c.startsWith('kind-')),cond:classes(n).find(c=>c.startsWith('cond-')),triangles:all(n,triangle).length}));
          out.legend=all(ids['map-legend-list'],n=>n.tag==='li').map(n=>({symbol:n.attrs['data-symbol']||null,text:n.textContent}));
        """, answer)
        triangles = {row["kind"]: row["triangles"] for row in seen["rows"] if row["triangles"]}
        self.assertEqual({"kind-attempt": 1}, triangles)                        # (S8: one triangle, on the attempt, and on nothing else)
        for row in seen["rows"]:
            if row.get("cond") in ("cond-needs-person", "cond-blocked"):
                self.assertEqual(0, row["triangles"], row)
        (symbol,) = [row for row in seen["legend"] if row["symbol"] == "attempt"]
        self.assertIn("An attempt: one execution of a task. It appears only on an attempt.", symbol["text"])
        html = page_text("agent-map.html")
        self.assertIn("a white triangle is an attempt", html)
        self.assertIn("not as a triangle", html)

    def test_no_model_or_vendor_name_is_drawn_on_any_card_and_a_models_identity_stays_in_the_panel(self) -> None:
        deny = [("cl" + "aude"), ("op" + "us"), ("son" + "net"), ("hai" + "ku"), ("co" + "dex"), ("g" + "pt"), ("open" + "ai"), ("anthro" + "pic"), ("gem" + "ini"), ("olla" + "ma"), ("lla" + "ma")]
        answer = copy.deepcopy(FIXTURE)
        for node in answer["nodes"]:
            if node["kind"] in ("capability", "connection", "attempt"):
                node["model_identity"] = "example-model-b"
        seen = cards(self, """
          boot(ROUTES({'/api/v1/agent-map':FIX}));await sleep(60);
          out.all=nodes().map(n=>texts(n).join(' | ')).join(' || ');out.ctl=ctl()?texts(ctl()).join(' | '):'';
          const cap=nodes().find(n=>nodeId(n)==='capability:cap-1');down(cap,5,5);up(5,5);out.panel=ids['map-panel-identity'].textContent;
        """, answer)
        drawn = (seen["all"] + " " + seen["ctl"]).lower()
        self.assertNotIn("example-model", drawn)
        for word in deny:
            self.assertNotIn(word, drawn, word)
        self.assertIn("Modelexample-model-b", seen["panel"])
        for name in ("agent-map.js", "agent-map.css", "agent-map.html"):
            source = page_text(name).lower()
            for word in deny:
                self.assertNotIn(word, source, f"{name}: {word}")


class GeometryTests(unittest.TestCase):
    def test_an_edge_leaves_each_card_on_its_rectangle_from_all_four_directions_and_diagonals(self) -> None:
        seen = cards(self, """
          boot(ROUTES());await sleep(60);
          const G=L();const home={x:0,y:0};const small={w:240,h:88,tag:false},tall={w:240,h:103,tag:false},anon={w:190,h:53,tag:false};
          const results=[];
          [small,tall,anon].forEach(a=>[small,tall,anon].forEach(b=>[[600,0],[-600,0],[0,400],[0,-400],[500,300],[-500,300],[500,-300],[-500,-300],[300,200],[0,260]].forEach(([dx,dy])=>{
            const there={x:dx,y:dy},g=G.edgeGeometry(home,a,there,b);
            results.push({a:a.h+'/'+a.w,b:b.h+'/'+b.w,dx:dx,dy:dy,drawn:g.drawn,start:onRect(g.x1,g.y1,G.rectOf(home,a)),end:onRect(g.x2,g.y2,G.rectOf(there,b)),
              startOutsideB:!insideStrict(g.x1,g.y1,G.rectOf(there,b)),endOutsideA:!insideStrict(g.x2,g.y2,G.rectOf(home,a))});})));
          out.results=results;
          out.touching=G.edgeGeometry(home,small,{x:200,y:0},small);out.same=G.edgeGeometry(home,small,home,small);
        """)
        for result in seen["results"]:
            with self.subTest(**result):
                self.assertTrue(result["drawn"] and result["start"] and result["end"] and result["startOutsideB"] and result["endOutsideA"])
        self.assertFalse(seen["touching"]["drawn"])      # (cards that touch or overlap along the line: no line is drawn)
        self.assertFalse(seen["same"]["drawn"])

    def test_the_automatic_layout_leaves_a_gap_between_cards_of_every_height_and_the_controller_is_above_them_all(self) -> None:
        answer = copy.deepcopy(FIXTURE)
        for index in range(8):
            answer["nodes"].append({"id": f"task:Z-{index}", "kind": "task", "label": f"Z {index}", "state": "QUEUED", "task_id": f"Z-{index}", "condition": "BLOCKED", "condition_words": "x " * 150})
        seen = cards(self, """
          boot(ROUTES({'/api/v1/agent-map':FIX}));await sleep(60);
          const s=S(),ids=s.shown;out.n=ids.length;out.bad=[];
          for(let i=0;i<ids.length;i++)for(let j=i+1;j<ids.length;j++){if(rectsOverlap(rectOf(ids[i]),rectOf(ids[j]),8))out.bad.push([ids[i],ids[j]]);}
          out.ctl=ctlRect();out.lowest=Math.min(...ids.map(id=>rectOf(id).y0));out.onTop=ids.every(id=>!rectsOverlap(rectOf(id),ctlRect(),8));out.separated=s.separated;
        """, answer)
        self.assertEqual([], seen["bad"])
        self.assertTrue(seen["onTop"])
        self.assertLess(seen["ctl"]["y1"], seen["lowest"])
        self.assertEqual([], seen["separated"])       # (the automatic arrangement never needs to be separated)

    def test_edges_end_on_the_card_rectangle_before_and_after_a_drag_at_three_zoom_levels_and_follow_live(self) -> None:
        seen = cards(self, """
          boot(ROUTES());await sleep(60);
          const check=()=>{const s=S(),es=FIX.edges.filter(e=>s.shown.includes(e.from)&&s.shown.includes(e.to));const paths=mapEdges().map(p=>seg(p.attrs.d));
            const bad=[];es.forEach(e=>{const a=rectOf(e.from),b=rectOf(e.to);if(!paths.some(p=>p&&onRect(p[0],p[1],a)&&onRect(p[2],p[3],b)))bad.push(e.from+'>'+e.to);});return {edges:es.length,paths:paths.length,bad:bad};};
          out.start=check();
          const a=nodes().find(n=>nodeId(n)==='task:T-a');out.runs=[];
          for(const factor of [0.5,1,2]){
            dispatch(ids['map-fit'],'click');
            const k=view().k;const want=factor;let guard=0;while(view().k>want*1.01&&guard++<60)dispatch(ids['map-zoom-out'],'click');guard=0;while(view().k<want*0.99&&guard++<60)dispatch(ids['map-zoom-in'],'click');
            const node=nodes().find(n=>nodeId(n)==='task:T-a');const id='task:T-a';const before=S().pos[id];const kk=view().k;
            down(node,100,100);move(100+80,100-60);
            const live=check();      // (while the pointer is still down: the edges follow)
            up(100+80,100-60);const after=S().pos[id];
            out.runs.push({k:Math.round(kk*100)/100,live:live,moved:[after.x-before.x,after.y-before.y],expected:[Math.round(80/kk),Math.round(-60/kk)],final:check()});
          }
        """)
        self.assertEqual([], seen["start"]["bad"])
        self.assertEqual(seen["start"]["edges"], seen["start"]["paths"])
        self.assertEqual(3, len(seen["runs"]))
        for run in seen["runs"]:
            with self.subTest(k=run["k"]):
                self.assertEqual([], run["live"]["bad"])
                self.assertEqual([], run["final"]["bad"])
                self.assertEqual(run["expected"], run["moved"])
        self.assertEqual([0.5, 1.0, 2.0], [round(run["k"] * 2) / 2 for run in seen["runs"]])      # (three different zoom levels)

    def test_every_card_variant_keeps_its_edge_on_its_rectangle_from_every_side(self) -> None:
        hub = {"id": "plan:hub", "kind": "plan", "label": "Hub", "state": "READY", "words": "Ready"}
        variants = [
            {"id": "task:V-1", "kind": "task", "label": "One line", "state": "RUNNING", "words": "Running", "condition": "RUNNING", "condition_words": "Running"},
            {"id": "task:V-2", "kind": "task", "label": "Two lines", "state": "BLOCKED", "words": "x", "condition": "BLOCKED", "condition_words": "Blocked: waiting for a decision from the person who asked"},
            {"id": "task:V-3", "kind": "task", "label": "Long words", "state": "BLOCKED", "words": "x", "condition": "BLOCKED", "condition_words": "Blocked: " + "the reason goes on and on " * 20},
            {"id": "task:V-4", "kind": "task", "label": "With a badge", "state": "BLOCKED", "words": "x", "condition": "BLOCKED", "condition_words": "Blocked", "badge": "REVIEW_REQUIRED"},
            {"id": "capability:V-5", "kind": "capability", "label": "agent-five", "state": "STALE", "words": "x", "condition": "DISCONNECTED", "condition_words": "Disconnected"},
            {"id": "attempt:V-6", "kind": "attempt", "label": "Attempt six", "state": "RUNNING", "words": "x", "condition": "RUNNING", "condition_words": "Running"},
            {"id": "hidden:9", "kind": "task", "label": ANON, "anonymous": True, "state": "RUNNING", "condition": "RUNNING"},
            {"id": "machine:V-8", "kind": "machine", "label": "machine-eight", "state": "APPROVED", "words": "x", "condition": "IDLE", "condition_words": "An approved machine"},
        ]
        answer = {**copy.deepcopy(FIXTURE), "nodes": [hub, *variants], "edges": [{"kind": "plan_task", "from": "plan:hub", "to": item["id"], "bundle": "plan:hub|" + item["id"], "bundle_count": 1} for item in variants]}
        around = {"plan:hub": [2400, 1600]}
        spots = [(600, 0), (-600, 0), (0, 380), (0, -380), (520, 330), (-520, 330), (520, -330), (-520, -330)]
        for index, item in enumerate(variants):
            around[item["id"]] = [2400 + spots[index][0], 1600 + spots[index][1]]
        layout = {key: {"x": value[0], "y": value[1]} for key, value in around.items() if not key.startswith("hidden")}
        seen = cards(self, """
          const L1={schema_version:'1.0',page:'agent-map',project:null,positions:%s,version:2,updated_at:null};
          boot(ROUTES({'/api/v1/agent-map':FIX,'/api/v1/ui-layouts':L1}));await sleep(60);
          dispatch(ids['map-disc-toggle'],'click');await sleep(30);      // (the disconnected variant is shown, so every card has its edge)
          const s=S(),shown=s.shown;out.shown=shown.length;out.separated=s.separated;
          const paths=mapEdges().map(p=>seg(p.attrs.d));out.paths=paths.length;
          out.rows=FIX.edges.filter(e=>shown.includes(e.from)&&shown.includes(e.to)).map(e=>{const a=rectOf(e.from),b=rectOf(e.to);
            return {to:e.to,ok:paths.some(p=>p&&onRect(p[0],p[1],a)&&onRect(p[2],p[3],b)),tag:new Map(s.size).get(e.to).tag,h:new Map(s.size).get(e.to).h};});
          out.overlap=[];for(let i=0;i<shown.length;i++)for(let j=i+1;j<shown.length;j++)if(rectsOverlap(rectOf(shown[i]),rectOf(shown[j]),0))out.overlap.push([shown[i],shown[j]]);
        """ % json.dumps(layout), answer)
        self.assertEqual(len(variants) + 1, seen["shown"])
        self.assertEqual([], seen["overlap"])
        for row in seen["rows"]:
            with self.subTest(to=row["to"]):
                self.assertTrue(row["ok"])
        heights = {row["to"]: row["h"] for row in seen["rows"]}
        self.assertGreater(heights["task:V-3"], heights["task:V-1"])                 # (the card's height follows its words)
        self.assertEqual(heights["task:V-3"], heights["task:V-2"] + 0)
        tags = {row["to"]: row["tag"] for row in seen["rows"]}
        self.assertTrue(tags["task:V-4"] and not tags["task:V-1"])                  # (a badge is part of the card's measured extent)
        self.assertEqual(8, seen["paths"])


class LayoutTests(unittest.TestCase):
    """S4: saved positions that would overlap are separated, in a fixed order, and a note offers Reset layout; nothing is saved by it."""

    def assertNoOverlap(self, seen: dict) -> None:   # noqa: N802
        self.assertEqual([], seen["overlap"])
        self.assertTrue(seen["clearOfController"])

    CHECK = """
      const s=S(),shown=s.shown;out.shown=shown.length;out.separated=s.separated;out.note=ids['map-note'].textContent;out.intents=intents.length;out.pos=s.pos;
      out.overlap=[];for(let i=0;i<shown.length;i++)for(let j=i+1;j<shown.length;j++)if(rectsOverlap(rectOf(shown[i]),rectOf(shown[j]),0))out.overlap.push([shown[i],shown[j]]);
      out.clearOfController=shown.every(id=>!rectsOverlap(rectOf(id),ctlRect(),0));
    """

    def old_adjacent_columns(self) -> dict:
        """An old layout: the nodes in columns 210 apart (the spacing of the circles), as the page used to save them."""
        columns = {"connection": 0, "capability": 0, "request": 1, "work_set": 1, "plan": 2, "task": 3, "attempt": 4, "machine": 5}
        placed: dict[str, int] = {}
        out = {}
        for node in FIXTURE["nodes"]:
            if node.get("anonymous"):
                continue
            column = columns[node["kind"]]
            row = placed.get(node["kind"] + str(column), 0)
            placed[node["kind"] + str(column)] = row + 1
            out[node["id"]] = {"x": 130 + column * 210, "y": 80 + row * 112 + (0 if node["kind"] != "capability" else 4 * 112)}
        return out

    def test_an_old_layout_with_columns_210_apart_loads_with_no_card_covering_another_and_says_so(self) -> None:
        layout = self.old_adjacent_columns()
        seen = cards(self, "const LAY={schema_version:'1.0',page:'agent-map',project:null,positions:%s,version:4,updated_at:null};boot(ROUTES({'/api/v1/ui-layouts':LAY}));await sleep(60);%s"
                     % (json.dumps(layout), self.CHECK))
        self.assertNoOverlap(seen)
        self.assertTrue(seen["separated"])                             # (some saved cards would have overlapped, so they were moved)
        self.assertIn("Select Reset layout", seen["note"])
        self.assertEqual(0, seen["intents"])                           # (nothing is saved by it)

    def test_a_partly_saved_layout_keeps_the_cards_that_fit_where_they_were_put_and_places_the_rest(self) -> None:
        layout = {"task:T-a": {"x": 4000, "y": 3000}, "machine:machine-1": {"x": 4000, "y": 3400}}
        seen = cards(self, "const LAY={schema_version:'1.0',page:'agent-map',project:null,positions:%s,version:4,updated_at:null};boot(ROUTES({'/api/v1/ui-layouts':LAY}));await sleep(60);%s"
                     % (json.dumps(layout), self.CHECK))
        self.assertNoOverlap(seen)
        self.assertEqual([4000, 3000], [seen["pos"]["task:T-a"]["x"], seen["pos"]["task:T-a"]["y"]])      # (kept exactly)
        self.assertEqual([4000, 3400], [seen["pos"]["machine:machine-1"]["x"], seen["pos"]["machine:machine-1"]["y"]])
        self.assertEqual([], seen["separated"])
        self.assertNotIn("Reset layout", seen["note"])

    def test_coincident_saved_positions_are_pulled_apart_in_a_fixed_order_by_id(self) -> None:
        layout = {node["id"]: {"x": 900, "y": 900} for node in FIXTURE["nodes"] if not node.get("anonymous")}
        script = "const LAY={schema_version:'1.0',page:'agent-map',project:null,positions:%s,version:4,updated_at:null};boot(ROUTES({'/api/v1/ui-layouts':LAY}));await sleep(60);%s" % (json.dumps(layout), self.CHECK)
        first = cards(self, script)
        self.assertNoOverlap(first)
        second = cards(self, script)
        self.assertEqual(first["pos"], second["pos"])                    # (deterministic)
        self.assertEqual([900, 900], [first["pos"]["attempt:att-1"]["x"], first["pos"]["attempt:att-1"]["y"]])      # (the first id in order keeps the place everyone asked for)
        self.assertIn("Reset layout", first["note"])

    def test_a_saved_layout_that_does_not_overlap_is_kept_exactly_and_reset_returns_to_the_automatic_arrangement(self) -> None:
        layout = {node["id"]: {"x": 150 + (index % 5) * 400, "y": 400 + (index // 5) * 300} for index, node in enumerate(n for n in FIXTURE["nodes"] if not n.get("anonymous"))}
        seen = cards(self, """
          const LAY={schema_version:'1.0',page:'agent-map',project:null,positions:%s,version:4,updated_at:null};boot(ROUTES({'/api/v1/ui-layouts':LAY}));await sleep(60);
          out.kept=Object.keys(%s).every(id=>S().pos[id].x===%s[id].x&&S().pos[id].y===%s[id].y);out.separated=S().separated;
          dispatch(ids['map-reset-layout'],'click');await sleep(60);
          const auto=L().autoLayout(FIX.nodes,FIX.edges);out.auto=Object.keys(auto).every(id=>!S().pos[id]||(S().pos[id].x===auto[id].x&&S().pos[id].y===auto[id].y));
          out.after=S().separated;out.sent=intents.map(i=>i.intent_type);
        """ % (json.dumps(layout), json.dumps(layout), json.dumps(layout), json.dumps(layout)))
        self.assertTrue(seen["kept"])
        self.assertEqual([], seen["separated"])
        self.assertTrue(seen["auto"])
        self.assertEqual(["ui.layout.reset"], seen["sent"])

    def test_the_pure_layout_function_is_deterministic_whatever_the_order_of_the_nodes(self) -> None:
        seen = cards(self, """
          boot(ROUTES());await sleep(60);
          const sizes=n=>({w:240,h:88,tag:false});const nodes_=FIX.nodes.filter(n=>!n.anonymous);const auto=L().autoLayout(nodes_,FIX.edges);
          const saved={};nodes_.forEach(n=>{saved[n.id]={x:500,y:500};});
          const a=L().resolveLayout(nodes_,auto,saved,sizes,[]),b=L().resolveLayout(nodes_.slice().reverse(),auto,saved,sizes,[]);
          out.same=JSON.stringify(a)===JSON.stringify(b);out.moved=a.moved.length;out.total=nodes_.length;
          const none=L().resolveLayout(nodes_,auto,{},sizes,[]);out.auto=Object.keys(auto).every(k=>none.pos[k].x===auto[k].x&&none.pos[k].y===auto[k].y);out.noneMoved=none.moved;
        """)
        self.assertTrue(seen["same"])
        self.assertEqual(seen["total"] - 1, seen["moved"])
        self.assertTrue(seen["auto"])
        self.assertEqual([], seen["noneMoved"])


class BadgeExtentTests(unittest.TestCase):
    def test_a_plan_badge_on_a_cards_top_edge_is_part_of_the_cards_extent_for_overlap(self) -> None:
        seen = cards(self, """
          boot(ROUTES());await sleep(60);
          const G=L();const plain={w:240,h:88,tag:false},badged={w:240,h:88,tag:true};
          out.plain=G.extentOf({x:0,y:100},plain);out.badged=G.extentOf({x:0,y:100},badged);
          // B sits 8 px above A: fine for a plain A, an overlap once A's badge (on its top edge) counts
          const nodes_=[{id:'task:A',kind:'task'},{id:'task:B',kind:'task'}];const auto={'task:A':{x:0,y:5000},'task:B':{x:0,y:6000}};
          const place=tag=>G.resolveLayout(nodes_,auto,{'task:A':{x:0,y:100},'task:B':{x:0,y:4}},n=>n.id==='task:A'?{w:240,h:88,tag:tag}:plain,[]);
          out.withoutBadge=place(false).moved;out.withBadge=place(true).moved;
        """)
        self.assertEqual(10, seen["plain"]["y0"] - seen["badged"]["y0"])
        self.assertEqual([], seen["withoutBadge"])
        self.assertEqual(["task:B"], seen["withBadge"])


class DisconnectedTests(unittest.TestCase):
    """S5: hidden by default; the count is always shown; a stub; the toggle; the list; focus order; fit; polling."""

    def test_the_page_asks_for_schema_1_1_and_hides_disconnected_agents_by_default_with_a_count_that_stays(self) -> None:
        seen = cards(self, """
          boot(ROUTES({'/api/v1/agent-map':FIX}));await sleep(60);
          out.urls=fetches.filter(f=>f.url.startsWith('/api/v1/agent-map')).map(f=>f.url);
          const s=S();out.shown=s.shown;out.hidden=s.hidden;out.count=ids['map-nodes'].children.filter(n=>classes(n).includes('map-node')).length;
          out.text=ids['map-disc-text'].textContent;out.pressed=ids['map-disc-toggle'].attrs['aria-pressed'];out.show=[ids['map-disc-show'].hidden,ids['map-disc-show'].textContent];
          out.headline=ids['map-state'].textContent;
          await fire(10000);await sleep(60);out.afterPoll=ids['map-disc-text'].textContent;
          ids['map-note'].textContent='';const a=nodes()[0];down(a,0,0);move(30,30);up(30,30);await fire(2000);await sleep(60);out.afterSave=ids['map-disc-text'].textContent;out.noteNow=ids['map-note'].textContent;
          dispatch(ids['map-fit'],'click');out.afterFit=ids['map-disc-text'].textContent;
        """, disconnected_fixture())
        self.assertTrue(all("schema=1.2" in url for url in seen["urls"]) and seen["urls"])
        self.assertEqual({"capability:cap-1", "machine:machine-1"}, set(seen["hidden"]))
        self.assertTrue(set(seen["hidden"]).isdisjoint(seen["shown"]))
        self.assertEqual(len(seen["shown"]), seen["count"])
        self.assertEqual(len(disconnected_fixture()["nodes"]) - 2, len(seen["shown"]))
        self.assertEqual("2 disconnected agents are hidden.", seen["text"])
        self.assertEqual(("false", False, "Show"), (seen["pressed"], seen["show"][0], seen["show"][1]))
        self.assertEqual("", seen["headline"])                                                # (FC-31.6e2b: the count sentence is gone from the status line)
        self.assertEqual(len(disconnected_fixture()["nodes"]), len(seen["shown"]) + len(seen["hidden"]))   # (hidden nodes still count: shown and hidden together are every node the read returned)
        for key in ("afterPoll", "afterSave", "afterFit"):
            self.assertEqual("2 disconnected agents are hidden.", seen[key], key)         # (across polling, saves and announcements)
        self.assertEqual("Layout saved.", seen["noteNow"])

    def test_p10_02_a_disconnected_agent_that_live_work_depends_on_is_always_shown_in_red_with_its_reason(self) -> None:
        seen = cards(self, """
          boot(ROUTES({'/api/v1/agent-map':FIX}));await sleep(60);
          const s=S();out.shown=s.shown;out.hidden=s.hidden;
          out.red=nodes().filter(n=>classes(n).includes('map-depended')).map(n=>nodeId(n)).sort();
          out.text=ids['map-disc-text'].textContent;out.show=ids['map-disc-show'].hidden;out.stubs=stubPaths().length;
          out.words=nodes().filter(n=>/^(machine|capability):/.test(nodeId(n))).map(n=>n.attrs['aria-label']).join(' | ');
        """, disconnected_fixture(live=True))
        self.assertEqual([], seen["hidden"])
        self.assertEqual(["capability:cap-1", "machine:machine-1"], seen["red"])
        self.assertTrue({"capability:cap-1", "machine:machine-1"} <= set(seen["shown"]))
        self.assertEqual(("2 disconnected agents have work in progress and are shown in red.", True, 0), (seen["text"], seen["show"], seen["stubs"]))
        self.assertEqual(2, seen["words"].count("Work in progress depends on it"))      # (the full reason, in each card's label; the status line itself may end in an ellipsis)

    def test_p10_02_only_the_agents_with_live_work_stay_shown_and_the_idle_one_is_hidden_and_counted(self) -> None:
        answer = disconnected_fixture(live=True)
        answer["edges"] = [edge for edge in answer["edges"] if not (edge["kind"] == "uses")]      # (nothing live uses the capability now)
        seen = cards(self, """
          boot(ROUTES({'/api/v1/agent-map':FIX}));await sleep(60);
          const s=S();out.hidden=s.hidden;out.red=nodes().filter(n=>classes(n).includes('map-depended')).map(n=>nodeId(n));
          out.text=ids['map-disc-text'].textContent;out.show=ids['map-disc-show'].hidden;
          dispatch(ids['map-disc-toggle'],'click');await sleep(30);
          out.after=ids['map-disc-text'].textContent;out.redAfter=nodes().filter(n=>classes(n).includes('map-depended')).map(n=>nodeId(n));
        """, answer)
        self.assertEqual((["capability:cap-1"], ["machine:machine-1"]), (seen["hidden"], seen["red"]))
        self.assertEqual(("1 disconnected agent is hidden. 1 disconnected agent has work in progress and is shown in red.", False), (seen["text"], seen["show"]))
        self.assertEqual("Showing all agents, including 1 disconnected. 1 disconnected agent has work in progress and is shown in red.", seen["after"])
        self.assertEqual(["machine:machine-1"], seen["redAfter"])      # (the idle disconnected capability, once shown, stays grey)

    def test_p10_02_an_unavailable_agent_is_red_only_while_live_work_depends_on_it_and_the_page_uses_the_controllers_live_rule(self) -> None:
        answer = copy.deepcopy(FIXTURE)
        for node in answer["nodes"]:
            if node["id"] == "machine:machine-1":
                node["condition"] = "UNAVAILABLE"
        seen = cards(self, "boot(ROUTES({'/api/v1/agent-map':FIX}));await sleep(60);out.red=nodes().filter(n=>classes(n).includes('map-depended')).map(n=>nodeId(n));", answer)
        self.assertEqual(["machine:machine-1"], seen["red"])      # (the connections that are UNAVAILABLE with no work are not red)
        source = (TEMPLATES / "agent-map.js").read_text(encoding="utf-8")
        found = re.search(r"const LIVE_ATTEMPT_STATES=\[([^\]]*)\];", source)
        self.assertIsNotNone(found)
        self.assertEqual(sorted(agent_map.LIVE_ATTEMPT_STATUSES), sorted(item.strip().strip("'") for item in found.group(1).split(",")))      # type: ignore[union-attr]
        css = (TEMPLATES / "agent-map.css").read_text(encoding="utf-8")
        self.assertIn(".map-node.cond-disconnected.map-depended,.map-node.cond-unavailable.map-depended{--cond-colour:var(--bad)", css)

    def test_with_none_disconnected_the_count_says_so_and_there_is_no_show_button(self) -> None:
        seen = cards(self, "boot(ROUTES());await sleep(60);out.text=ids['map-disc-text'].textContent;out.hidden=ids['map-disc-show'].hidden;out.pressed=ids['map-disc-toggle'].attrs['aria-pressed'];")
        self.assertEqual(("No agents are disconnected.", True, "false"), (seen["text"], seen["hidden"], seen["pressed"]))

    def test_a_task_whose_agent_is_hidden_stays_visible_with_a_short_stub_and_toggling_back_restores_the_edges(self) -> None:
        seen = cards(self, """
          boot(ROUTES({'/api/v1/agent-map':FIX}));await sleep(60);
          const before={edges:mapEdges().length,stubs:stubPaths().length,stubLabels:all(ids['map-edges'],n=>classes(n).includes('map-stub-label')).map(n=>n.textContent)};
          const shownTasks=S().shown.filter(id=>/^(attempt|hidden)/.test(id));
          const att=nodes().find(n=>nodeId(n)==='attempt:att-1');out.aria=att.attrs['aria-label'];
          const stub=stubPaths().map(p=>seg(p.attrs.d)),r=rectOf('attempt:att-1');out.stubOnCard=stub.some(p=>p&&onRect(p[0],p[1],r));out.stubLen=stub.map(p=>Math.round(Math.hypot(p[2]-p[0],p[3]-p[1])));
          out.before=before;out.noEdgeToHidden=mapEdges().every(p=>seg(p.attrs.d));
          dispatch(ids['map-disc-toggle'],'click');await sleep(30);
          out.after={edges:mapEdges().length,stubs:stubPaths().length,nodes:nodes().length,text:ids['map-disc-text'].textContent,pressed:ids['map-disc-toggle'].attrs['aria-pressed'],show:ids['map-disc-show'].textContent};
          dispatch(ids['map-disc-show'],'click');await sleep(30);
          out.again={edges:mapEdges().length,stubs:stubPaths().length,nodes:nodes().length,text:ids['map-disc-text'].textContent,pressed:ids['map-disc-toggle'].attrs['aria-pressed']};
        """, disconnected_fixture())
        self.assertEqual(["agent disconnected"] * seen["before"]["stubs"], seen["before"]["stubLabels"])
        self.assertEqual(1, seen["before"]["stubs"])                              # (the finished attempt depended on a hidden agent; P10-02: live work never leaves an agent hidden)
        self.assertTrue(seen["stubOnCard"])
        self.assertEqual({44}, set(seen["stubLen"]))                              # (short: the same length for all)
        self.assertIn("Its agent is disconnected and hidden", seen["aria"])
        self.assertEqual((0, 14, "Showing all agents, including 2 disconnected.", "true", "Hide"), (seen["after"]["stubs"], seen["after"]["nodes"], seen["after"]["text"], seen["after"]["pressed"], seen["after"]["show"]))
        self.assertGreater(seen["after"]["edges"], seen["before"]["edges"])        # (the edges to the agents are back)
        self.assertEqual(len(disconnected_fixture()["edges"]), seen["after"]["edges"])
        self.assertEqual((seen["before"]["edges"], seen["before"]["stubs"], 12, "2 disconnected agents are hidden.", "false"),
                         (seen["again"]["edges"], seen["again"]["stubs"], seen["again"]["nodes"], seen["again"]["text"], seen["again"]["pressed"]))

    def test_hidden_agents_are_not_focusable_not_in_the_tab_order_and_not_reached_by_the_arrow_keys(self) -> None:
        seen = cards(self, """
          boot(ROUTES({'/api/v1/agent-map':FIX}));await sleep(60);
          out.tab=nodes().map(n=>nodeId(n));out.menus=menuButtons().map(n=>n.attrs['aria-label']);
          out.focusable=all(ids['map-nodes'],n=>n.attrs.tabindex==='0').length;
          // from every shown card, an arrow key never lands on a hidden agent
          const reached=new Set();for(const n of nodes()){for(const key of ['ArrowLeft','ArrowRight','ArrowUp','ArrowDown']){doc.activeElement=null;dispatch(n,'keydown',{key:key});if(doc.activeElement)reached.add(nodeId(doc.activeElement));}}
          out.reached=Array.from(reached);
        """, disconnected_fixture())
        self.assertTrue(set(seen["tab"]).isdisjoint({"capability:cap-1", "machine:machine-1"}))
        self.assertFalse([name for name in seen["menus"] if name in ("Menu for ep-1", "Menu for machine-1")])
        self.assertTrue(set(seen["reached"]).isdisjoint({"capability:cap-1", "machine:machine-1"}))
        self.assertEqual(2 * len(seen["tab"]), seen["focusable"])             # (every shown card and its menu button, and nothing else)

    def test_an_arrow_key_skips_a_hidden_agent_that_sits_in_the_way_and_lands_on_the_next_shown_card(self) -> None:
        layout = {"task:T-a": {"x": 1000, "y": 1000}, "capability:cap-1": {"x": 1310, "y": 1000}, "attempt:att-1": {"x": 1620, "y": 1000}, "machine:machine-1": {"x": 5000, "y": 5000}}
        seen = cards(self, """
          const LAY={schema_version:'1.0',page:'agent-map',project:null,positions:%s,version:3,updated_at:null};
          boot(ROUTES({'/api/v1/agent-map':FIX,'/api/v1/ui-layouts':LAY}));await sleep(60);
          const a=nodes().find(n=>nodeId(n)==='task:T-a');doc.activeElement=null;dispatch(a,'keydown',{key:'ArrowRight'});
          out.landed=doc.activeElement?nodeId(doc.activeElement):null;out.hidden=S().hidden;
        """ % json.dumps(layout), disconnected_fixture())
        self.assertIn("capability:cap-1", seen["hidden"])
        self.assertIsNotNone(seen["landed"])                      # (not a dead end at the hidden agent: the key lands on a card that is shown)
        self.assertNotIn(seen["landed"], seen["hidden"])

    def test_the_list_view_follows_the_same_choice_and_says_how_many_are_hidden(self) -> None:
        seen = cards(self, """
          boot(ROUTES({'/api/v1/agent-map':FIX}));await sleep(60);
          dispatch(ids['map-list-toggle'],'click');
          const rows=()=>all(ids['map-list-nodes'],n=>n.tag==='tr').map(n=>n.textContent);
          const edges=()=>all(ids['map-list-edges'],n=>n.tag==='tr').length;
          out.hiddenRows=rows();out.hiddenEdges=edges();out.note=ids['map-list-disc'].textContent;
          dispatch(ids['map-disc-toggle'],'click');await sleep(30);
          out.shownRows=rows();out.shownEdges=edges();out.noteShown=ids['map-list-disc'].textContent;
        """, disconnected_fixture())
        self.assertEqual(12, len(seen["hiddenRows"]))
        self.assertFalse([row for row in seen["hiddenRows"] if "machine-1" in row or "ep-1" in row])
        self.assertEqual("2 disconnected agents are hidden.", seen["note"])
        self.assertEqual(14, len(seen["shownRows"]))
        self.assertGreater(seen["shownEdges"], seen["hiddenEdges"])
        self.assertEqual("Showing all agents, including 2 disconnected.", seen["noteShown"])

    def test_fit_uses_only_the_shown_cards_and_a_hidden_one_far_away_does_not_shrink_the_view(self) -> None:
        layout = {"machine:machine-1": {"x": 3000, "y": 1800}}
        seen = cards(self, """
          const LAY={schema_version:'1.0',page:'agent-map',project:null,positions:%s,version:3,updated_at:null};
          boot(ROUTES({'/api/v1/agent-map':FIX,'/api/v1/ui-layouts':LAY}));await sleep(60);
          dispatch(ids['map-fit'],'click');out.hiddenK=view().k;
          const inside=()=>S().shown.every(id=>{const r=rectOf(id),v=view();const x0=v.x+r.x0*v.k,x1=v.x+r.x1*v.k,y0=v.y+r.y0*v.k,y1=v.y+r.y1*v.k;return x0>=-1&&y0>=-1&&x1<=1001&&y1<=601;});
          out.hiddenInside=inside();
          dispatch(ids['map-disc-toggle'],'click');await sleep(30);dispatch(ids['map-fit'],'click');
          out.shownK=view().k;out.shownInside=inside();
        """ % json.dumps(layout), disconnected_fixture())
        self.assertTrue(seen["hiddenInside"] and seen["shownInside"])
        self.assertGreater(seen["hiddenK"], 1.8 * seen["shownK"])               # (with the far card shown the view has to be much smaller)

    def test_a_panel_open_on_an_agent_that_becomes_hidden_closes_and_a_hidden_agents_saved_place_comes_back_with_it(self) -> None:
        layout = {"capability:cap-1": {"x": 3000, "y": 2000}}
        seen = cards(self, """
          const LAY={schema_version:'1.0',page:'agent-map',project:null,positions:%s,version:3,updated_at:null};
          let answer=clone(FIX);let cap=answer.nodes.find(n=>n.id==='capability:cap-1');cap.condition='IDLE';cap.condition_words='x';
          boot(ROUTES({'/api/v1/agent-map':()=>answer,'/api/v1/ui-layouts':LAY}));await sleep(60);
          const n=nodes().find(x=>nodeId(x)==='capability:cap-1');down(n,1,1);up(1,1);out.open=!ids['map-panel'].hidden;
          answer=clone(FIX);cap=answer.nodes.find(x=>x.id==='capability:cap-1');cap.condition='DISCONNECTED';cap.condition_words='Disconnected';
          await fire(10000);await sleep(60);out.closed=ids['map-panel'].hidden;out.hiddenNow=S().hidden;
          dispatch(ids['map-disc-toggle'],'click');await sleep(30);out.pos=S().pos['capability:cap-1'];
        """ % json.dumps(layout), disconnected_fixture())
        self.assertEqual((True, True, ["capability:cap-1"]), (seen["open"], seen["closed"], [item for item in seen["hiddenNow"] if item == "capability:cap-1"]))
        self.assertEqual({"x": 3000, "y": 2000}, seen["pos"])


class ControllerCardTests(unittest.TestCase):
    """S3 and S6: a card the page draws from the safety bar's own answer; fixed, read-only, never saved."""

    def test_the_card_shows_online_paused_draining_and_emergency_stop_with_the_precedence_the_contract_gives(self) -> None:
        seen = cards(self, """
          boot(ROUTES());await sleep(60);
          const sw=(e,p,d)=>({level:'ok',headline:'x',rows:[],switches:{emergency_stop:e,paused:p,workers_drain:d}});
          out.rows=[];
          for(const e of [false,true])for(const p of [false,true])for(const d of [false,true]){setHealth(sw(e,p,d));
            out.rows.push({e:e,p:p,d:d,words:ctlWords(),cls:classes(ctl()),aria:ctl().attrs['aria-label'],glyph:all(ctl(),x=>x.className==='map-state-badge').map(b=>texts(b).join(''))});}
          setHealth(null);out.none=ctlWords();
          out.states=L().CONTROLLER_STATES;
        """)
        expected = {(False, False, False): "Online", (False, False, True): "Draining", (False, True, False): "Paused", (False, True, True): "Paused, workers draining"}
        for row in seen["rows"]:
            with self.subTest(e=row["e"], p=row["p"], d=row["d"]):
                want = "Emergency stop" if row["e"] else expected[(row["e"], row["p"], row["d"])]
                self.assertEqual(want, row["words"])
                self.assertIn(want, row["aria"])
                self.assertIn("Owns the records", row["aria"])
        classes_by_words = {row["words"]: set(row["cls"]) for row in seen["rows"]}
        self.assertIn("ctl-online", classes_by_words["Online"])
        self.assertIn("ctl-paused", classes_by_words["Paused"])
        self.assertIn("ctl-draining", classes_by_words["Draining"])
        self.assertIn("ctl-stop", classes_by_words["Emergency stop"])
        self.assertEqual("Unknown", seen["none"])
        self.assertEqual({"EMERGENCY_STOP", "PAUSED_DRAINING", "PAUSED", "DRAINING", "ONLINE", "UNKNOWN"}, set(seen["states"]))

    def test_an_unreadable_or_odd_status_is_unknown_never_a_safe_sounding_word(self) -> None:
        seen = cards(self, """
          boot(ROUTES());await sleep(60);
          const cases={nothing:null,empty:{},noSwitches:{rows:[]},stringy:{switches:{emergency_stop:'false',paused:'false',workers_drain:'false'}},partial:{switches:{paused:false}},
            nulls:{switches:{emergency_stop:null,paused:null,workers_drain:null}},array:{switches:[false,false,false]},text:'online'};
          out.rows={};Object.keys(cases).forEach(k=>{setHealth(cases[k]);out.rows[k]=ctlWords();});
          out.noShell=L().controllerStateOf(undefined);
        """)
        for name, words in seen["rows"].items():
            self.assertEqual("Unknown", words, name)
        self.assertEqual("UNKNOWN", seen["noShell"])

    def test_the_card_shows_only_what_the_safety_bar_shows_whatever_else_the_health_answer_carries(self) -> None:
        sentinel = "SENTINEL-" + "ROW-FACT"
        seen = cards(self, """
          boot(ROUTES());await sleep(60);
          // an administrator's answer carries more than a reader's: sign-in warnings, rows, facts. None of it may reach the card.
          const richer=clone(OK_HEALTH);richer.headline='%(s)s headline';richer.rows.push({area:'models',facts:{secret:'%(s)s fact'}});richer.sign_in_warnings=['%(s)s warning'];richer.switches.extra='%(s)s';
          const reader=clone(OK_HEALTH);delete reader.rows;
          out.cards={};
          [['admin',richer],['operator',OK_HEALTH],['reader',reader]].forEach(([name,h])=>{setHealth(h);out.cards[name]=texts(ctl()).join('|')+'#'+ctl().attrs['aria-label'];});
          setHealth(null);out.cards.unreadable=texts(ctl()).join('|')+'#'+ctl().attrs['aria-label'];
        """ % {"s": sentinel})
        for name, text in seen["cards"].items():
            self.assertNotIn(sentinel, text, name)
        for name in ("admin", "operator", "reader"):
            self.assertEqual(seen["cards"]["operator"], seen["cards"][name], name)      # (the same card for every reader class that has the same switches)
        self.assertIn("Unknown", seen["cards"]["unreadable"])
        self.assertEqual({"Controller", "Owns the records", "\u2713", "Online"}, set(seen["cards"]["admin"].split("#")[0].split("|")))

    def test_the_card_makes_no_read_of_its_own_and_follows_the_shells_health_callback(self) -> None:
        source = (TEMPLATES / "agent-map.js").read_text(encoding="utf-8")
        body = source[source.index("function currentHealth()"):source.index("function bundleGroups()")]
        self.assertNotIn("apiGet", body)
        self.assertNotIn("fetch(", body)
        self.assertIn("door.health()", body)
        self.assertIn("onHealth", source)
        seen = cards(self, """
          boot(ROUTES());await sleep(60);const before=fetches.length;
          setHealth({switches:{emergency_stop:true,paused:false,workers_drain:false}});out.words=ctlWords();out.reads=fetches.length-before;out.callbacks=HEALTH.callbacks.length;
        """)
        self.assertEqual(("Emergency stop", 0, 1), (seen["words"], seen["reads"], seen["callbacks"]))

    def test_the_card_is_not_a_node_and_cannot_be_moved_selected_acted_on_or_saved(self) -> None:
        seen = cards(self, """
          boot(ROUTES({'/api/v1/ui-layouts':LAYOUT({},3)}));setHealth(OK_HEALTH);await sleep(60);
          const card=ctl(),at0=clone(S().controller);
          out.notNode=!nodes().includes(card)&&!menuButtons().some(b=>b.attrs['aria-label']&&/Controller/.test(b.attrs['aria-label']));
          out.inNodesLayer=all(ids['map-nodes'],n=>/Controller/.test(n.attrs['aria-label']||'')).length;
          out.focusable=all(card,n=>n.attrs.tabindex!==undefined).length;out.role=card.attrs.role;
          // pointer: down, move, up on the card and on its parts, at the card and at the canvas
          const parts=all(card,n=>true);const before=clone(view());
          parts.forEach(part=>{dispatch(part,'pointerdown',{pointerId:1,clientX:300,clientY:100,button:0});move(380,160);up(380,160);});
          out.pointerMoved=JSON.stringify(S().controller)!==JSON.stringify(at0);out.viewMoved=JSON.stringify(view())!==JSON.stringify(before);
          // keyboard: arrows and Enter on the card, and on every focus
          ['ArrowLeft','ArrowRight','ArrowUp','ArrowDown','Enter',' ','ContextMenu'].forEach(key=>{dispatch(card,'keydown',{key:key});parts.forEach(p=>dispatch(p,'keydown',{key:key,shiftKey:true}));});
          // the context menu
          const e=dispatch(card,'contextmenu',{clientX:5,clientY:5});parts.forEach(p=>dispatch(p,'contextmenu',{clientX:5,clientY:5}));
          out.menuOpened=!ids['map-menu'].hidden;out.panelOpened=!ids['map-panel'].hidden;
          // drag every other card, nudge one, reset, and read what was saved
          const a=nodes()[0];down(a,0,0);move(50,50);up(50,50);await fire(2000);await sleep(30);
          dispatch(ids['map-reset-layout'],'click');await sleep(60);
          out.saved=intents.filter(i=>i.intent_type==='ui.layout.save').map(i=>Object.keys(i.params.positions));out.resets=intents.filter(i=>i.intent_type==='ui.layout.reset').length;
          out.after=clone(S().controller);out.same=JSON.stringify(out.after)===JSON.stringify(at0);out.fixed=at0;
          out.timers=pending().filter(t=>t.ms===2000).length;
        """)
        self.assertTrue(seen["notNode"])
        self.assertEqual((0, 0, "group"), (seen["inNodesLayer"], seen["focusable"], seen["role"]))
        self.assertFalse(seen["pointerMoved"])
        self.assertFalse(seen["menuOpened"])
        self.assertFalse(seen["panelOpened"])
        self.assertTrue(seen["same"])
        for keys in seen["saved"]:
            self.assertFalse([key for key in keys if "ontroller" in key], keys)       # (a saved layout never names it)
        self.assertEqual(1, seen["resets"])

    def test_the_card_does_not_depend_on_where_the_cards_are_and_has_a_line_to_each_shown_agent_that_follows_a_drag(self) -> None:
        seen = cards(self, """
          boot(ROUTES());setHealth(OK_HEALTH);await sleep(60);
          const s=S();const agents=s.shown.filter(id=>/^(connection|capability|machine):/.test(id));
          out.agents=agents.length;out.lines=ctlLines().length;
          const lineEnds=()=>ctlLines().map(p=>seg(p.attrs.d)).filter(Boolean);
          out.startOnCard=lineEnds().every(l=>onRect(l[0],l[1],ctlRect()));out.endOnAgent=agents.every(id=>lineEnds().some(l=>onRect(l[2],l[3],rectOf(id))));
          const at0=clone(s.controller);const d0=ctlLines().map(p=>p.attrs.d).join('|');
          const a=nodes().find(n=>nodeId(n)==='machine:machine-1');down(a,0,0);move(120,90);const live=ctlLines().map(p=>p.attrs.d).join('|');up(120,90);
          out.followed=live!==d0;out.sameCard=JSON.stringify(S().controller)===JSON.stringify(at0);
          out.endsStillOn=agents.every(id=>ctlLines().map(p=>seg(p.attrs.d)).filter(Boolean).some(l=>onRect(l[2],l[3],rectOf(id))));
          out.edgesLayerHasNone=all(ids['map-edges'],n=>classes(n).includes('map-edge-controller')).length;
        """)
        self.assertEqual(seen["agents"], seen["lines"])
        self.assertTrue(seen["startOnCard"] and seen["endOnAgent"] and seen["endsStillOn"])
        self.assertTrue(seen["followed"] and seen["sameCard"])
        self.assertEqual(0, seen["edgesLayerHasNone"])          # (the card's lines are drawing, not map edges: they are not in the layer the map's edges are counted in)


STALE_WORDS = " (last known; the controller did not answer just now)"


class ControllerAfterAFailedReadTests(unittest.TestCase):
    """R2: after a failed health read the card says it is the last known state, as the bar does, in a neutral colour; the next good read returns it to normal."""

    def test_a_good_read_a_failed_read_and_a_good_read_again(self) -> None:
        seen = cards(self, """
          boot(ROUTES());await sleep(60);
          const sw=(e)=>({level:'ok',headline:'x',rows:[],switches:{emergency_stop:e,paused:false,workers_drain:false}});
          const look=()=>({words:ctlWords(),cls:classes(ctl()),aria:ctl().attrs['aria-label'],lines:all(ctl(),x=>x.className==='map-words').length,h:S().controller.h,y:S().controller.y});
          setHealth(sw(true));out.good=look();
          failRead();out.failed=look();
          setHealth(sw(false));out.again=look();
          failRead();out.failedOnline=look();
          setHealth(null);failRead();out.never=look();
        """)
        self.assertEqual("Emergency stop", seen["good"]["words"])
        self.assertNotIn("ctl-stale", seen["good"]["cls"])
        self.assertEqual("Emergency stop" + STALE_WORDS, seen["failed"]["words"])           # (the bar's own words)
        self.assertIn("ctl-stale", seen["failed"]["cls"])                                     # (neutral colour, not the state's)
        self.assertIn("ctl-stop", seen["failed"]["cls"])
        self.assertIn(STALE_WORDS.strip(), seen["failed"]["aria"])
        self.assertLessEqual(seen["failed"]["lines"], 4)
        self.assertGreater(seen["failed"]["h"], seen["good"]["h"])                           # (the card grows to hold the words, its top stays put)
        self.assertEqual(seen["good"]["y"] - seen["good"]["h"] / 2, seen["failed"]["y"] - seen["failed"]["h"] / 2)
        self.assertEqual(("Online", False), (seen["again"]["words"], "ctl-stale" in seen["again"]["cls"]))
        self.assertEqual("Online" + STALE_WORDS, seen["failedOnline"]["words"])
        self.assertEqual("Unknown", seen["never"]["words"])                                   # (no good read ever: Unknown, with nothing "last known")
        self.assertNotIn("ctl-stale", seen["never"]["cls"])

    def test_the_stale_colour_is_neutral_in_the_style_sheet(self) -> None:
        css = (TEMPLATES / "agent-map.css").read_text(encoding="utf-8")
        rule = re.search(r"\.ctl-stale\{([^}]*)\}", css).group(1)
        self.assertIn("--cond-colour:var(--muted)", rule)
        self.assertLess(css.index(".ctl-stop{"), css.index(".ctl-stale{"))                   # (it comes after the states, so it wins)

    def test_the_shell_tells_a_listener_a_read_failed_and_changes_nothing_for_the_others(self) -> None:
        script = SHELL_DOM + r"""
(async()=>{
  const out={};let failing=false;const answers=[];
  const good=()=>response(200,OKHEALTH());
  const window=boot(['SHELL'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':()=>{if(failing)throw new Error('down');return good();}});
  await sleep(30);
  const shell=window.ForgeShell;let good_calls=0,failed_calls=0,lastArg=null,failArgs=null;
  shell.onHealth(h=>{good_calls++;lastArg=h;});shell.onHealthFailure((...a)=>{failed_calls++;failArgs=a;});
  out.registered={good:good_calls,failed:failed_calls,failedFlag:shell.healthFailed()};      // (a late onHealth still gets the answer already held; a failure callback gets nothing yet)
  const before=shell.health();
  failing=true;const t=pending().find(x=>x.ms>=8000);t.fired=true;await t.cb();await sleep(10);
  out.afterFail={good:good_calls,failed:failed_calls,failArgs:failArgs,flag:shell.healthFailed(),kept:shell.health()===before,bar:ids['bar-state'].textContent};
  failing=false;const t2=pending().find(x=>x.ms>=8000);t2.fired=true;await t2.cb();await sleep(10);
  out.afterGood={good:good_calls,failed:failed_calls,flag:shell.healthFailed(),arg:!!(lastArg&&Array.isArray(lastArg.rows)),bar:ids['bar-state'].textContent};
  out.api=['onHealthFailure','healthFailed','onHealth','health'].map(k=>typeof shell[k]);
  console.log(JSON.stringify(out));process.exit(0);
})();
"""
        seen = run_node(self, script.replace("'SHELL'", json.dumps(str(TEMPLATES / "shell.js"))), "shell.js")
        self.assertEqual({"good": 1, "failed": 0, "failedFlag": False}, seen["registered"])
        self.assertEqual((1, 1, [], True), (seen["afterFail"]["good"], seen["afterFail"]["failed"], seen["afterFail"]["failArgs"], seen["afterFail"]["flag"]))
        self.assertTrue(seen["afterFail"]["kept"])                                            # (health() keeps the last answer, as before)
        self.assertEqual("Controller: Running (last known; the controller did not answer just now)", seen["afterFail"]["bar"])   # (the bar is as it was)
        self.assertEqual((2, 1, False, True, "Controller: Running"), (seen["afterGood"]["good"], seen["afterGood"]["failed"], seen["afterGood"]["flag"], seen["afterGood"]["arg"], seen["afterGood"]["bar"]))
        self.assertEqual(["function"] * 4, seen["api"])

    def test_the_status_page_the_other_user_of_the_shells_health_callback_is_untouched(self) -> None:
        source = (TEMPLATES / "status.js").read_text(encoding="utf-8")
        self.assertIn("ForgeShell.onHealth(renderHealth)", source)
        # (D-120: the Status page now registers a health-failure callback on purpose, so that is no longer asserted absent)
        shell = (TEMPLATES / "shell.js").read_text(encoding="utf-8")
        self.assertEqual(1, shell.count("S.listeners.forEach(callback=>"))                  # (the success path calls its listeners exactly as before)


class DroppedOnTheControllerTests(unittest.TestCase):
    """R1: a card dropped or nudged onto the Controller card ends just below it, with the separation margin; the saved position is the corrected one."""

    CHECK = """
      const clear=id=>{const s=S(),r=rectOf(id),f=s.footprint,c=ctlRect();
        return {x:s.pos[id].x,y:s.pos[id].y,overFoot:r.x0-4<f.x1&&f.x0<r.x1+4&&r.y0-4<f.y1&&f.y1>f.y0&&f.y0<r.y1+4,overCard:rectsOverlap(r,c,0),gap:r.y0-4-f.y1};};
    """

    def test_a_drop_on_the_controller_by_the_pointer_ends_just_below_it_and_saves_the_corrected_place(self) -> None:
        seen = cards(self, self.CHECK + """
          boot(ROUTES({'/api/v1/ui-layouts':LAYOUT({},2)}));await sleep(60);
          const id='task:T-a',a=nodes().find(n=>nodeId(n)===id),s0=S(),k=s0.view.k,c=s0.controller,p=s0.pos[id];
          down(a,100,100);move(100+(c.x-p.x)*k,100+(c.y-p.y)*k);out.during=S().pos[id];up(100+(c.x-p.x)*k,100+(c.y-p.y)*k);
          out.after=clear(id);await fire(2000);await sleep(30);
          out.saved=intents.filter(i=>i.intent_type==='ui.layout.save').map(i=>i.params.positions[id]);out.target={x:c.x,y:c.y};out.h=new Map(S().size).get(id).h;out.foot=S().footprint;
          // a drop on another card is left as it is (S4 separates such cards when the layout loads)
          const b=nodes().find(n=>nodeId(n)==='task:T-b'),pb=S().pos['task:T-b'],pa=S().pos[id],kk=S().view.k;
          down(b,10,10);move(10+(pa.x-pb.x)*kk,10+(pa.y-pb.y)*kk);up(10+(pa.x-pb.x)*kk,10+(pa.y-pb.y)*kk);out.cardOnCard=rectsOverlap(rectOf('task:T-b'),rectOf(id),0);
        """)
        self.assertEqual(seen["target"]["x"], seen["during"]["x"])                       # (it really was dropped on the Controller card's centre)
        self.assertFalse(seen["after"]["overCard"])
        self.assertFalse(seen["after"]["overFoot"])
        self.assertEqual(seen["target"]["x"], seen["after"]["x"])                       # (directly below it)
        self.assertAlmostEqual(seen["foot"]["y1"] + 4 + seen["h"] / 2, seen["after"]["y"], delta=1.0)
        self.assertLessEqual(abs(seen["after"]["gap"]), 1.0)                            # (just clear: the separation margin and no more)
        self.assertEqual([{"x": seen["after"]["x"], "y": seen["after"]["y"]}], seen["saved"])      # (the corrected place is what is saved)
        self.assertTrue(seen["cardOnCard"])

    def test_a_nudge_onto_the_controller_ends_just_below_it_says_so_and_saves_the_corrected_place(self) -> None:
        seen = cards(self, self.CHECK + """
          boot(ROUTES({'/api/v1/ui-layouts':LAYOUT({},2)}));await sleep(60);
          const id='task:T-a',a=nodes().find(n=>nodeId(n)===id),s0=S(),k=s0.view.k,c=s0.controller,f=s0.footprint,p=s0.pos[id],h=new Map(s0.size).get(id).h;
          // first place it clear, a little below the Controller card, with the pointer
          const wantY=Math.ceil(f.y1+4+h/2)+20,sx=100+(c.x-p.x)*k,sy=100+(wantY-p.y)*k;
          down(a,100,100);move(sx,sy);up(sx,sy);out.placed=clear(id);
          down(a,5,5);up(5,5);const sel=nodes().find(n=>nodeId(n)===id);      // (a click selects it)
          out.selected=classes(sel).includes('map-selected');
          dispatch(sel,'keydown',{key:'ArrowUp',shiftKey:true});
          out.after=clear(id);out.note=ids['map-note'].textContent;
          dispatch(sel,'keydown',{key:'ArrowUp',shiftKey:true});out.again=clear(id);
          await fire(2000);await sleep(30);out.saved=intents.filter(i=>i.intent_type==='ui.layout.save').map(i=>i.params.positions[id]);
        """)
        self.assertFalse(seen["placed"]["overCard"] or seen["placed"]["overFoot"])
        self.assertTrue(seen["selected"])
        self.assertFalse(seen["after"]["overCard"] or seen["after"]["overFoot"])
        self.assertLessEqual(abs(seen["after"]["gap"]), 1.0)
        self.assertIn("just below the Controller card", seen["note"])                        # (the announcement says so)
        self.assertEqual(seen["after"], seen["again"])                                       # (pushing on stays clear of it)
        self.assertEqual({"x": seen["after"]["x"], "y": seen["after"]["y"]}, seen["saved"][-1])

    def test_a_drop_just_clear_of_the_controller_is_left_where_it_is_and_the_function_is_the_one_the_separation_uses(self) -> None:
        seen = cards(self, self.CHECK + """
          boot(ROUTES({'/api/v1/ui-layouts':LAYOUT({},2)}));await sleep(60);
          const id='task:T-a',a=nodes().find(n=>nodeId(n)===id),s0=S(),k=s0.view.k,c=s0.controller,f=s0.footprint,p=s0.pos[id],h=new Map(s0.size).get(id).h;
          const wantY=Math.ceil(f.y1+4+h/2);const sx=100+(c.x-p.x)*k,sy=100+(wantY-p.y)*k;
          down(a,100,100);move(sx,sy);up(sx,sy);out.after=clear(id);out.wantY=wantY;
        """)
        self.assertAlmostEqual(seen["wantY"], seen["after"]["y"], delta=1.5)
        self.assertFalse(seen["after"]["overCard"])


class ArrivalTests(unittest.TestCase):
    """R3: the map opens at Fit to view when that is readable (at least 0.75); otherwise at 0.75, at the top, centred on the Controller card; a refresh never moves a view the person has changed."""

    def test_a_large_map_opens_at_three_quarters_at_the_top_centred_on_the_controller_with_a_short_note(self) -> None:
        seen = cards(self, """
          boot(ROUTES());setHealth(OK_HEALTH);await sleep(60);
          const s=S(),v=s.view,c=s.controller;
          out.view=v;out.ctlScreen={cx:v.x+c.x*v.k,top:v.y+(c.y-c.h/2)*v.k,bottom:v.y+(c.y+c.h/2)*v.k,left:v.x+(c.x-c.w/2)*v.k,right:v.x+(c.x+c.w/2)*v.k};
          out.headline=ids['map-state'].textContent;out.arrival=ids['map-arrival'].textContent;
          dispatch(ids['map-fit'],'click');out.fit=view();out.afterFit=ids['map-state'].textContent;out.arrivalAfterFit=ids['map-arrival'].textContent;
        """)
        self.assertEqual(0.75, seen["view"]["k"])
        self.assertAlmostEqual(500, seen["ctlScreen"]["cx"], delta=0.5)                      # (centred on the Controller card; the stage is 1000 wide)
        self.assertTrue(0 <= seen["ctlScreen"]["top"] <= 20 and seen["ctlScreen"]["bottom"] < 600 and seen["ctlScreen"]["left"] >= 0 and seen["ctlScreen"]["right"] <= 1000)
        self.assertEqual("", seen["headline"])                                                 # (FC-31.6e2b: nothing in the status line, so the map does not move when the sentence goes)
        self.assertTrue(seen["arrival"].startswith("The map starts at the top"))
        self.assertIn("select Fit to view to see all of it", seen["arrival"])                  # (the words do not imply the whole map is in view; they sit below the map)
        self.assertLess(seen["fit"]["k"], 0.75)                                                # (Fit to view still fits everything, below 0.75)
        self.assertEqual(("", ""), (seen["afterFit"], seen["arrivalAfterFit"]))              # (Fit empties the arrival sentence; the status line was and stays empty)

    def test_a_small_map_opens_at_fit_with_no_extra_sentence(self) -> None:
        answer = copy.deepcopy(FIXTURE)
        keep = {"task:T-a", "task:T-b", "plan:plan-1"}
        answer["nodes"] = [node for node in answer["nodes"] if node["id"] in keep]
        answer["edges"] = [edge for edge in answer["edges"] if edge["from"] in keep and edge["to"] in keep]
        seen = cards(self, """
          boot(ROUTES({'/api/v1/agent-map':FIX}));setHealth(OK_HEALTH);await sleep(60);
          out.opened=clone(view());dispatch(ids['map-fit'],'click');out.fit=clone(view());out.headline=ids['map-state'].textContent;
        """, answer)
        self.assertGreaterEqual(seen["opened"]["k"], 0.75)
        self.assertEqual(seen["opened"], seen["fit"])                                          # (it opened at Fit to view)

    def test_a_refresh_never_moves_a_view_the_person_has_changed_and_reset_layout_opens_the_map_the_same_way(self) -> None:
        seen = cards(self, """
          boot(ROUTES());await sleep(60);
          out.opened=clone(view());
          dispatch(ids['map-zoom-in'],'click');dispatch(ids['map-zoom-in'],'click');
          dispatch(ids['map-canvas'],'pointerdown',{pointerId:2,clientX:500,clientY:500,target:ids['map-canvas']});dispatch(ids['map-canvas'],'pointermove',{pointerId:2,clientX:540,clientY:470});dispatch(ids['map-canvas'],'pointerup',{pointerId:2,clientX:540,clientY:470});
          const mine=clone(view());out.mine=mine;out.noteGone=ids['map-arrival'].textContent==='';out.stateAfterPan=ids['map-state'].textContent;
          await fire(10000);await sleep(60);await fire(10000);await sleep(60);
          out.afterPolls=clone(view());out.polled=fetches.filter(f=>f.url.startsWith('/api/v1/agent-map')).length;
          dispatch(ids['map-reset-layout'],'click');await sleep(60);out.afterReset=clone(view());out.resetNote=ids['map-arrival'].textContent;out.resetState=ids['map-state'].textContent;
        """)
        self.assertNotEqual(seen["opened"], seen["mine"])
        self.assertEqual(seen["mine"], seen["afterPolls"])                                       # (polling does not reset a zoomed or panned view)
        self.assertGreaterEqual(seen["polled"], 3)
        self.assertTrue(seen["noteGone"])
        self.assertEqual("", seen["stateAfterPan"])                                              # (the first pan or zoom leaves the status line as it was: the map does not jump)
        self.assertEqual("", seen["resetState"])
        self.assertEqual(seen["opened"], seen["afterReset"])                                     # (Reset layout opens the map as it opens on arrival)
        self.assertIn("Fit to view", seen["resetNote"])


class LegendAndWordsTests(unittest.TestCase):
    def test_the_legend_has_a_card_swatch_for_every_condition_including_disconnected_below_the_map_and_above_the_help(self) -> None:
        html = page_text("agent-map.html")
        self.assertLess(html.index('id="map-stage"'), html.index('id="map-legend"'))
        self.assertLess(html.index('id="map-legend"'), html.index('id="map-help"'))
        seen = cards(self, """
          boot(ROUTES());await sleep(60);
          out.rows=all(ids['map-legend-list'],n=>n.tag==='li').map(n=>({condition:n.attrs['data-condition']||null,badge:n.attrs['data-badge']||null,symbol:n.attrs['data-symbol']||null,text:n.textContent,
            svg:all(n,x=>x.tag==='svg').length}));
          out.order=Array.from(Object.keys(L().CONDITIONS));
        """)
        order = [row["condition"] for row in seen["rows"] if row["condition"]]
        self.assertEqual(list(agent_map.CONDITIONS_1_2), order)
        (plug,) = [row for row in seen["rows"] if row["condition"] == "DISCONNECTED"]
        self.assertIn("Disconnected", plug["text"])
        self.assertIn("hidden unless you choose Show disconnected", plug["text"])
        self.assertEqual(1, plug["svg"])                         # (the plug is drawn, not a letter)
        self.assertEqual(list(agent_map.BADGES), [row["badge"] for row in seen["rows"] if row["badge"]])
        self.assertEqual(1, len([row for row in seen["rows"] if row["symbol"] == "attempt"]))

    def test_blocked_has_its_own_colour_and_failed_and_stopped_stay_red_and_idle_is_green(self) -> None:
        css = (TEMPLATES / "agent-map.css").read_text(encoding="utf-8")
        rule = lambda name: re.search(r"(?m)^[^{}\n]*\." + name + r"\b[^{}\n]*\{([^{}]*)\}", css).group(1)      # noqa: E731
        self.assertIn("--cond-colour:var(--state-blocked)", rule("cond-blocked"))      # (P2-10: no longer the amber of paused and draining)
        self.assertIn("--cond-colour:var(--warn)", rule("ctl-paused"))
        self.assertIn("--cond-width:5", rule("cond-blocked"))
        for name in ("cond-stopped", "cond-failed", "cond-stop-requested", "cond-stop-unconfirmed"):
            self.assertIn("--cond-colour:var(--bad)", rule(name), name)
        self.assertIn("--cond-colour:var(--ok)", rule("cond-idle"))
        self.assertIn("--cond-dash:", rule("cond-disconnected"))
        self.assertIn("--cond-colour:var(--neutral)", rule("cond-disconnected"))
        seen = cards(self, "boot(ROUTES());await sleep(60);out.c=L().CONDITIONS;")
        self.assertEqual("!", seen["c"]["BLOCKED"]["glyph"])
        self.assertEqual("plug", seen["c"]["DISCONNECTED"]["icon"])
        self.assertEqual("✓", seen["c"]["IDLE"]["glyph"])

    def test_the_new_page_words_are_the_words_the_guide_and_the_document_say(self) -> None:
        guide = (ROOT / "docs" / "guides" / "agent-map.md").read_text(encoding="utf-8")
        js = (TEMPLATES / "agent-map.js").read_text(encoding="utf-8")
        html = page_text("agent-map.html")
        for words in ("Show disconnected", "Controller", "Owns the records", "agent disconnected", "Reset layout"):
            self.assertIn(words, guide, words)
            self.assertTrue(words in js or words in html, words)
        self.assertIn("Some cards overlapped, so they were moved apart on this page.", guide)
        self.assertIn("Some cards overlapped, so they were moved apart on this page.", js)


class SafeRenderingTests(unittest.TestCase):
    def test_no_dom_injection_sink_no_inline_style_and_no_inline_handler(self) -> None:
        js = (TEMPLATES / "agent-map.js").read_text(encoding="utf-8")
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setAttribute('style'", 'setAttribute("style"', "srcdoc", "javascript:", "createContextualFragment"):
            self.assertNotIn(sink, js, sink)
        self.assertNotRegex(js, r"setAttribute\(\s*['\"]on[a-z]+['\"]")
        html = page_text("agent-map.html")
        self.assertNotRegex(html, r"\sstyle\s*=")
        self.assertNotRegex(html, r"\son[a-z]+\s*=")
        css = (TEMPLATES / "agent-map.css").read_text(encoding="utf-8")
        self.assertNotIn("@import", css)
        self.assertNotIn("url(", css)

    def test_text_from_the_answer_is_set_as_text_not_markup_on_a_card(self) -> None:
        payload = "<img src=x onerror=alert(1)>"
        answer = copy.deepcopy(FIXTURE)
        node = next(item for item in answer["nodes"] if item["id"] == "task:T-a")
        node["label"], node["condition_words"] = payload, payload
        seen = cards(self, """
          boot(ROUTES({'/api/v1/agent-map':FIX}));await sleep(60);
          const t=nodes().find(n=>(n.attrs['aria-label']||'').startsWith('Task: '));
          out.tags=all(ids['map-nodes'],n=>/^(img|script|iframe)$/.test(n.tag)).length;out.text=texts(nodeWith('Task: <img')||t).join('|');
        """, answer)
        self.assertEqual(0, seen["tags"])
        self.assertIn("<img", seen["text"])


class DocTests(unittest.TestCase):
    def test_every_example_in_the_new_section_matches_the_code_and_the_schema(self) -> None:
        section = DOC[DOC.index("### 6.5 Disconnected agents and machines (schema 1.1)"):DOC.index("## 7. Edges")]
        for line in re.findall(r'"(https://controller\.example\.test/api/v1/agent-map[^"]*)"', section):
            query = line.split("?", 1)[1] if "?" in line else ""
            options = dict(part.split("=", 1) for part in query.split("&") if part)
            if options.get("schema") in ("1.0", "1.1", "1.2", None):
                agent_map.parse_schema(options)
                agent_map.parse_query({key: value for key, value in options.items()}, NOW)
            else:
                with self.assertRaises(agent_map.AgentMapInvalid):
                    agent_map.parse_schema(options)
        for text in re.findall(r"```json schema-1\.1\n(.*?)\n```", section, re.S):
            node = json.loads(text)
            self.assertEqual("DISCONNECTED", node["condition"])
            node_schema = SCHEMA_V11["$defs"]["node"]
            jsonschema.Draft202012Validator({**node_schema, "$defs": SCHEMA_V11["$defs"]}).validate(node)
            self.assertEqual(agent_map.DISCONNECTED_WORDS["machine"], node["condition_words"])

    def test_the_decision_table_names_every_row_and_the_constants_the_code_uses(self) -> None:
        section = DOC[DOC.index("### 6.5 Disconnected agents and machines (schema 1.1)"):DOC.index("## 7. Edges")]
        for row in ("M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "C1", "C2", "C3", "C4", "C5", "C6", "K1", "V1"):
            self.assertIn(f"| {row} |", section, row)
        for name in ("DISCONNECTED_AFTER_SECONDS", "CLOCK_SKEW_SECONDS"):
            self.assertIn(name, section)
        self.assertIn("schema=1.1", section)
        self.assertIn("agent-map-v1.1.schema.json", DOC)
        self.assertIn("never changes", DOC)


if __name__ == "__main__":
    unittest.main()
