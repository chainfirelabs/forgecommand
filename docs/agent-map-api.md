# Agent Map API

`GET /api/v1/agent-map` answers one question: **who is doing what right now, and what work links them.** It returns a read-only graph of the configured agents (the job connections and the Fleet's
worker capabilities), the approved machines, the execution instances (attempts) and the work that links them (requests, plans, sets of work and tasks). It is built from the controller's own durable records only. Asking changes nothing, starts
nothing and contacts nothing. The page that draws it ([The Agent Map](guides/agent-map.md)) saves where a person drags the nodes, through the layout read and the two layout intents of [section 12](#12-saved-layouts), and lets a person act on work through the
existing intent pipeline ([section 13](#13-acting-on-work)). Since FC-22.4 every node carries the **condition** the controller derived from its own records, with the words for it ([section 6.1](#61-the-condition-of-a-node)); the page maps a condition to a color, a shape and an icon. Since FC-22.5 the acceptance suite (`tests/test_agent_map_acceptance.py`, [section 14](#14-scope-and-acceptance)) shows each observable criterion of the design through the real service. The same package completed the page's user guide.

All examples use neutral names: the project `example/example-project`, the model identities `example-model-a` and `example-model-b`, and a controller at `https://controller.example.test`. Replace them with your own.

Contents: [1 Who may read it](#1-who-may-read-it) · [2 What each reader sees](#2-what-each-reader-sees) · [3 Query parameters](#3-query-parameters) · [4 A full example](#4-a-full-example) ·
[5 The answer, field by field](#5-the-answer-field-by-field) · [6 Nodes](#6-nodes) · [7 Edges](#7-edges) · [8 Identity fields](#8-identity-fields) · [9 Causes](#9-causes-of-stopped-work) · [10 Bounds](#10-bounds-and-truncated) ·
[11 Errors](#11-errors) · [12 Saved layouts](#12-saved-layouts) · [13 Acting on work](#13-acting-on-work) · [14 Scope and acceptance](#14-scope-and-acceptance)

## 1. Who may read it

- Anyone **signed in** whose credentials include the `read` scope: a person on the dashboard or with a token, or an automation principal with `read`.
- Without sign-in the answer is **401**. Without the `read` scope it is **403**.
- The route is served only to signed-in readers. It is **not** served on the unauthenticated, read-only loopback listener that serves the Status snapshot (there it answers 404 `not_found`): the map names
  tasks and attempts, and that listener cannot tell who is asking.
- It is read-only. Nothing can be sent to it (POST, PUT, PATCH and DELETE are refused), and building the map writes nothing to the controller's records. (As for every signed-in request, a device's first request after
  30 minutes of quiet is noted as a sign-in; that is not part of the map.)

```bash
curl -s -H "Authorization: Bearer $TOKEN" "https://controller.example.test/api/v1/agent-map?filter=current"
```

## 2. What each reader sees

The map follows the same visibility rule as the Status page. Each task is judged for the reader who asks.

| Reader | Sees |
| --- | --- |
| An administrator, or the workstation | Everything, in full. |
| A person or automation principal with read access to a project | The work of that project in full: tasks, attempts, plans, requests, sets of work. |
| Any signed-in reader | The configured agents (the four jobs and the Fleet's worker capabilities) and the approved machines. These are the system's capacity, as on the Status page. |
| A reader with no access to a project | Each task of that project as a **shape** only (below). |
| A reader whose access cannot be decided | Shapes only. Unknown visibility is treated as no visibility. |

A task the reader may not read appears as a node of kind `task` with `"anonymous": true` and the label **a task in a project not shared with you**. It keeps only its `state`, its `words` and (since FC-22.4) its `condition`, which is worked out from the state alone (so the shape of the
work, and how much of it is moving, is visible). It carries no title, project, request, plan, attempt, worker, model, cause, hold, who stopped it, corrected plan or result. Its `id` is `hidden:<n>`: a number that is new in every answer and is
never derived from the real task id. Its attempts are not nodes. Its request, plan and set of work are left out too, unless the reader may read them through another task in the same plan.

Edges to a hidden task keep their `kind` but carry no `task_id` and no `link`. The machine and the capability a hidden task is running on are shown as everyone's capacity (an edge from the hidden
shape to the machine or capability) and name nothing of the task.

A hidden task, as the reader sees it (the full example in [section 4](#4-a-full-example) has one):

```json
{"id": "hidden:1", "kind": "task", "label": "a task in a project not shared with you", "anonymous": true, "state": "RUNNING", "words": "Being worked on", "condition": "RUNNING"}
```

The same task as a reader with access sees it:

```json
{"id": "task:T-a", "kind": "task", "label": "Objective of T-a", "state": "RUNNING", "words": "Being worked on", "task_id": "T-a", "held": false, "repository_id": "example/example-project", "updated_at": "2026-10-20T11:00:00+00:00", "request_id": "rq-0123456789abcdef", "attempt_number": 1, "condition": "RUNNING", "condition_words": "Being worked on"}
```

## 3. Query parameters

All four are optional. An unknown option, a repeated option or an option with no `=` is refused with **400**.

| Parameter | Default | Meaning |
| --- | --- | --- |
| `filter` | `current` | `current`: work that has not ended, its requests, plans, sets of work and live attempts, **and (since FC-22.5) the last attempt of a task that stopped or that is queued to start again**, so the machine and the capability the task depended on can be named. `completed`: work that ended (accepted, ready to publish, failed or canceled) at or after `since`. `history`: everything touched at or after `since`. The configured agents and machines are in every filter. |
| `since` | none for `current` (ignored); seven days before now for `completed`; **required** for `history` | The start of the period, an ISO 8601 time **with a zone**, for example `2026-10-13T00:00:00Z`. It may not be in the future and may not be more than **90 days** before now. A `+` in a zone offset must be sent as `%2B` (or use `Z`). |
| `project` | all projects | A repository id such as `example/example-project`. Limits the work to that project. A project the reader may not read, and a project that does not exist, both give **404** `not_found` ("That project is not known to you."), so the answer never reveals whether a project exists. The configured agents and machines are still shown. |
| `schema` | `1.0` | **Since FC-33.3.** The version of the answer: `1.0` (what every client has always received, byte for byte) `1.1`, the same answer in which an agent or a machine that is not answering has the condition `DISCONNECTED` ([section 6.5](#65-disconnected-agents-and-machines-schema-11)), or `1.2`, which is 1.1 plus the condition `NO_ACTIVITY` and the last-activity facts ([section 6.6](#66-no-activity-schema-12)). Any other value is refused with **400**. The Agent Map page asks for `1.2`. |

## 4. A full example

`GET /api/v1/agent-map`, as a reader who may read `example/example-project` only. It has every kind of node and every kind of edge, and one hidden task (the work of a project not shared with this reader, running on
the same machine and capability). Identifiers are shortened.

```json
{
  "schema_version": "1.0",
  "generated_at": "2026-10-20T12:00:00+00:00",
  "filter": "current",
  "since": null,
  "project": null,
  "nodes": [
    {"id": "connection:planner", "kind": "connection", "label": "Planner", "state": "configured", "words": "Connections are assigned", "role": "planner", "connection_id": "conn-plan", "connection_ids": ["conn-plan"], "adapter_kind": "example-tool", "model_identity": "example-model-a", "condition": "IDLE", "condition_words": "Connections are assigned"},
    {"id": "connection:reviewer", "kind": "connection", "label": "Reviewer", "state": "configured", "words": "Connections are assigned", "role": "reviewer", "connection_id": "conn-review", "connection_ids": ["conn-review"], "adapter_kind": "local-model", "endpoint_id": "ep-1", "condition": "IDLE", "condition_words": "Connections are assigned"},
    {"id": "connection:approval_recommender", "kind": "connection", "label": "Approval advice", "state": "unassigned", "words": "No connection is assigned", "role": "approval_recommender", "condition": "UNAVAILABLE", "condition_words": "No connection is assigned"},
    {"id": "connection:answerer", "kind": "connection", "label": "Answerer", "state": "unassigned", "words": "No connection is assigned", "role": "answerer", "condition": "UNAVAILABLE", "condition_words": "No connection is assigned"},
    {"id": "capability:cap-1", "kind": "capability", "label": "ep-1", "state": "AVAILABLE", "words": "Ready for work", "capability_id": "cap-1", "dispatchable": true, "endpoint_id": "ep-1", "model_identity": "example-model-b", "adapter_kind": "example-adapter", "machine_id": "machine-1", "condition": "ACTIVE_AGENT", "condition_words": "Ready for work, in use now"},
    {"id": "machine:machine-1", "kind": "machine", "label": "machine-1", "state": "APPROVED", "words": "An approved machine", "machine_id": "machine-1", "adapter_kind": "SSH", "last_contact_at": "2026-10-20T11:54:00+00:00", "condition": "ACTIVE_AGENT", "condition_words": "An approved machine — in use now"},
    {"id": "hidden:1", "kind": "task", "label": "a task in a project not shared with you", "anonymous": true, "state": "RUNNING", "words": "Being worked on", "condition": "RUNNING"},
    {"id": "task:T-a", "kind": "task", "label": "Objective of T-a", "state": "RUNNING", "words": "Being worked on", "task_id": "T-a", "held": false, "repository_id": "example/example-project", "updated_at": "2026-10-20T11:00:00+00:00", "request_id": "rq-0123456789abcdef", "attempt_number": 1, "condition": "RUNNING", "condition_words": "Being worked on"},
    {"id": "plan:plan-1", "kind": "plan", "label": "Plan plan-1", "state": "ACTIVE", "plan_id": "plan-1", "repository_id": "example/example-project", "created_at": "2026-10-18T20:00:00+00:00"},
    {"id": "request:rq-0123456789abcdef", "kind": "request", "label": "Request rq-0123456789abcdef", "request_id": "rq-0123456789abcdef"},
    {"id": "work_set:set-0123456789abcdef", "kind": "work_set", "label": "Set of work for group example-group", "set_id": "set-0123456789abcdef", "group_id": "example-group", "set_state": "COLLECTING"},
    {"id": "attempt:att-1", "kind": "attempt", "label": "T-a attempt 1", "state": "RUNNING", "words": "Being worked on", "task_id": "T-a", "attempt_id": "att-1", "attempt_number": 1, "dispatch_id": "dispatch-att-1", "lease_id": "lease-att-1", "worker_id": "worker-att-1", "model_identity": "example-model-b", "adapter_kind": "example-adapter", "machine_id": "machine-1", "capability_id": "cap-1", "started_at": "2026-10-20T11:30:00+00:00", "condition": "RUNNING", "condition_words": "Being worked on"},
    {"id": "task:T-b", "kind": "task", "label": "Objective of T-b", "state": "QUEUED", "words": "Waiting: held by a person", "task_id": "T-b", "held": true, "hold_mode": "FINISH_STEP", "held_since": "2026-10-20T09:30:00+00:00", "repository_id": "example/example-project", "updated_at": "2026-10-20T10:00:00+00:00", "request_id": "rq-0123456789abcdef", "attempt_number": 1, "condition": "HELD", "condition_words": "Waiting: held by a person"},
    {"id": "task:T-c", "kind": "task", "label": "Objective of T-c", "state": "BLOCKED", "words": "Blocked", "task_id": "T-c", "held": false, "repository_id": "example/example-project", "updated_at": "2026-10-20T09:00:00+00:00", "request_id": "rq-0123456789abcdef", "attempt_number": 1, "cause": "WORKER_OUTCOME", "cause_label": "The worker's result was not accepted", "needs_human": true, "condition": "BLOCKED", "condition_words": "Blocked: The worker's result was not accepted. Review required: a corrected plan is waiting for confirmation", "badge": "REVIEW_REQUIRED", "pending_plan": {"status": "READY", "expires_at": "2026-10-20T12:20:00+00:00", "plan_id": "wp-0123456789abcdef", "request_id": "rq-0123456789abcdef"}}
  ],
  "edges": [
    {"kind": "runs_on", "from": "hidden:1", "to": "machine:machine-1", "bundle": "hidden:1|machine:machine-1", "bundle_count": 1},
    {"kind": "uses", "from": "hidden:1", "to": "capability:cap-1", "bundle": "hidden:1|capability:cap-1", "bundle_count": 1},
    {"kind": "reviewed_by", "from": "connection:reviewer", "to": "hidden:1", "bundle": "connection:reviewer|hidden:1", "bundle_count": 1},
    {"kind": "request_plan", "from": "request:rq-0123456789abcdef", "to": "plan:plan-1", "bundle": "request:rq-0123456789abcdef|plan:plan-1", "bundle_count": 1},
    {"kind": "planned_by", "from": "connection:planner", "to": "plan:plan-1", "bundle": "connection:planner|plan:plan-1", "bundle_count": 1},
    {"kind": "plan_task", "from": "plan:plan-1", "to": "task:T-a", "task_id": "T-a", "link": "/review/rq-0123456789abcdef", "bundle": "plan:plan-1|task:T-a", "bundle_count": 1},
    {"kind": "set_task", "from": "work_set:set-0123456789abcdef", "to": "task:T-a", "task_id": "T-a", "link": "/review/rq-0123456789abcdef", "bundle": "work_set:set-0123456789abcdef|task:T-a", "bundle_count": 1},
    {"kind": "task_attempt", "from": "task:T-a", "to": "attempt:att-1", "task_id": "T-a", "link": "/review/rq-0123456789abcdef", "bundle": "task:T-a|attempt:att-1", "bundle_count": 1},
    {"kind": "runs_on", "from": "attempt:att-1", "to": "machine:machine-1", "task_id": "T-a", "link": "/review/rq-0123456789abcdef", "bundle": "attempt:att-1|machine:machine-1", "bundle_count": 1},
    {"kind": "uses", "from": "attempt:att-1", "to": "capability:cap-1", "task_id": "T-a", "link": "/review/rq-0123456789abcdef", "bundle": "attempt:att-1|capability:cap-1", "bundle_count": 1},
    {"kind": "plan_task", "from": "plan:plan-1", "to": "task:T-b", "task_id": "T-b", "link": "/review/rq-0123456789abcdef", "bundle": "plan:plan-1|task:T-b", "bundle_count": 1},
    {"kind": "set_task", "from": "work_set:set-0123456789abcdef", "to": "task:T-b", "task_id": "T-b", "link": "/review/rq-0123456789abcdef", "bundle": "work_set:set-0123456789abcdef|task:T-b", "bundle_count": 1},
    {"kind": "reviewed_by", "from": "connection:reviewer", "to": "task:T-b", "task_id": "T-b", "link": "/review/rq-0123456789abcdef", "bundle": "connection:reviewer|task:T-b", "bundle_count": 1},
    {"kind": "plan_task", "from": "plan:plan-1", "to": "task:T-c", "task_id": "T-c", "link": "/review/rq-0123456789abcdef", "bundle": "plan:plan-1|task:T-c", "bundle_count": 1},
    {"kind": "set_task", "from": "work_set:set-0123456789abcdef", "to": "task:T-c", "task_id": "T-c", "link": "/review/rq-0123456789abcdef", "bundle": "work_set:set-0123456789abcdef|task:T-c", "bundle_count": 1},
    {"kind": "depends_on", "from": "task:T-b", "to": "task:T-a", "task_id": "T-b", "link": "/review/rq-0123456789abcdef", "bundle": "task:T-b|task:T-a", "bundle_count": 1}
  ],
  "truncated": false,
  "counts": {"nodes": 14, "edges": 16, "nodes_left_out": 0, "edges_left_out": 0, "tables_limited": [], "files_unreadable": 0},
  "projects": ["example/example-project"],
  "projects_truncated": false
}
```

## 5. The answer, field by field

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | string | `"1.0"` (the default), whose schema is [`schemas/agent-map-v1.schema.json`](../schemas/agent-map-v1.schema.json) and never changes; or, when the client sent `schema=1.1`, `"1.1"`, whose schema is [`schemas/agent-map-v1.1.schema.json`](../schemas/agent-map-v1.1.schema.json) (the same, with the condition `DISCONNECTED` added and nothing else); or, when the client sent `schema=1.2`, `"1.2"`, whose schema is [`schemas/agent-map-v1.2.schema.json`](../schemas/agent-map-v1.2.schema.json) (1.1 plus the condition `NO_ACTIVITY` and the last-activity fields, nothing else). Schemas 1.0 and 1.1 never change. |
| `generated_at` | string | When the answer was built (UTC, ISO 8601). Every record in it was read in one read transaction, so the picture is of one moment. |
| `filter` | string | The filter used: `current`, `completed` or `history`. |
| `since` | string or null | The start of the period in UTC, or `null` for `current`. |
| `project` | string or null | The project asked for, or `null` for all. |
| `nodes` | array | The nodes (at most 500). |
| `edges` | array | The edges (at most 2,000). |
| `truncated` | boolean | `true` when something was left out: more nodes or edges than the limits, or a table read reached its own limit. The answer is never cut silently. |
| `projects` | array of strings | **Since FC-22.6.** The ids of the registered projects the reader may read, sorted, **whether or not any of their work is in view** (so a project picker can offer a project that has no work right now). A project the reader may not read is never in it, and a reader who may read nothing gets `[]`. At most **500** are listed. |
| `projects_truncated` | boolean | **Since FC-22.6.** `true` when the reader may read more than 500 projects and `projects` is cut at 500 (the first 500 in sorted order). Otherwise `false`. |
| `counts` | object | `nodes` and `edges`, how many are shown; `nodes_left_out` and `edges_left_out`, how many were left out by the limits (0 when nothing was); `tables_limited`, the names of any table reads that reached their limit; since FC-22.4 `files_unreadable`, how many request or plan files could not be read while looking for corrected plans that wait for a person ([section 6.4](#64-corrected-plans-that-wait-for-a-person)). |

## 6. Nodes

Every node has `id`, `kind` and `label`. Its id is `<kind>:<record id>` and is stable across reads (except `hidden:<n>`). Every other field appears **only when the record has it**; nothing is invented. Text from records is
cleaned (control characters removed, web addresses replaced, secret-looking values redacted) and bounded.

| `kind` | One for each | `state` is | Notes |
| --- | --- | --- | --- |
| `connection` | Job: `planner`, `reviewer`, `approval_recommender`, `answerer`, and any other job in the settings | `configured` (a connection is assigned to the job), `unassigned`, or `unknown` (the settings could not be read) | A configured agent: always shown. `connection_id` is the first connection of the job's ordered list and `connection_ids` is the whole list (up to 5). No program path, address or key is ever shown. |
| `capability` | Fleet worker capability still in the configuration | `AVAILABLE`, `UNAVAILABLE`, `STALE` (not observed recently) or `UNKNOWN` | A configured agent. `dispatchable` says whether work may be sent to it. |
| `machine` | Approved machine, and (since FC-22.5) a machine that is **no longer approved** when a loaded attempt ran on it | The machine's record state: `APPROVED`, or `QUARANTINED`, `REFUSED` or `REVOKED` | The machine that runs the controller itself has no machine record, so no node. A machine that is not approved is on the map only where an attempt on the map ran on it (it has a `runs_on` edge), is `UNAVAILABLE`, and says so in `words` ("A machine whose approval was withdrawn", "A machine that was refused", "A machine that is waiting for approval"). |
| `request` | Request that made a plan | none | Shown only to a reader who may open its review page. |
| `plan` | Work plan | The plan's status | Shown only through a task the reader may read. |
| `work_set` | Set of work across a group's projects | none | Shown only through a task the reader may read. **Since FC-22.3** it carries `set_state` (`COLLECTING`, `READY`, `APPROVED`, `REJECTED`, `BLOCKED`, `CANCELLED` or `COMPLETE`, as `forgecommand changeset show` derives it) **only for a reader who may read every project in the set**: the state of a set says something about all of its steps. |
| `task` | Task | The controller's raw task state | `words` is the plain description of the state. Blocked, stopped and failed tasks add `cause` and `cause_label` (and, for the cause `CAPABILITY_UNAVAILABLE`, `cause_subject`: [section 9](#9-causes-of-stopped-work)); a task waiting for a person adds `needs_human: true`. **Since FC-22.3** a task the reader may read also carries `held` (always: `true` while a person holds it, otherwise `false`), `hold_mode` and `held_since` (only while held) and, when the reader may open the request it belongs to, `request_id`. A held task that has not started says "Waiting: held by a person" in `words`; a held task that is running says so after its usual words. |
| `attempt` | Execution instance of a task | The attempt's raw status | Labeled with the task's name and the attempt number. Joined with its lease and worker. |

`state` and `words` are the raw records and are unchanged. **Since FC-22.4** a node also carries `condition` and `condition_words`, which are what the page shows (next section).

### 6.1 The condition of a node

Since FC-22.4 (decision D-067) the controller decides what each node is doing and says it in a closed set. `condition` is one of the seventeen names below (eighteen in schema 1.1, which adds `DISCONNECTED`: [section 6.5](#65-disconnected-agents-and-machines-schema-11); nineteen in schema 1.2, which also adds `NO_ACTIVITY`: [section 6.6](#66-no-activity-schema-12)); `condition_words` is the sentence that goes with it. The rule is in
the controller (`forgecommand.agent_map`) and is tested as a matrix; the page only draws it, so a color never adds a judgment of its own. A condition is worked out from records only: a worker, a model or a terminal that
says a task stopped changes nothing here. A `request`, a `plan` and a `work_set` node have no condition, because the table does not define one for them.

| `condition` | Evidence (all from the controller's records) | `condition_words` | The page draws it as |
| --- | --- | --- | --- |
| `RUNNING` | The task is being worked on or checked (reserved, running, collecting a result, verifying, documenting, reviewing, integrating) and is not held | The task's usual words | Blue, with a moving dashed ring |
| `HOLD_REQUESTED` | A person holds the task and it is reserved or running now | Hold requested: the running step finishes, nothing further starts | Blue, with an amber ring and a pause mark |
| `HELD` | A person holds the task and it is not reserved or running | Waiting: held by a person | Gray, with an amber ring and a pause mark |
| `BLOCKED` | The task is in a stopped state (stalled, blocked, needs another attempt, blocked by policy, machine unreachable, remote state differs, or failed with a recorded cause) | Blocked: followed by the cause label (`reason unknown` when the cause is `UNKNOWN`, see [section 9](#9-causes-of-stopped-work)) | Red, a thick filled outline, with `!` |
| `STOP_REQUESTED` | The task is `CANCEL_REQUESTED` and the request is younger than the stop deadline ([6.3](#63-the-stop-deadline-unable-to-confirm)) | Stop requested | A red dashed outline, with `!` |
| `STOP_UNCONFIRMED` | The task is `CANCEL_REQUESTED` at or past the deadline, **or the time of the request cannot be found** | Unable to confirm the stop: the worker has not been proven stopped | A red dotted outline, with `?` |
| `STOPPED` | The task is `CANCELED`: the controller recorded that the stop was completed | Stopped by a person, an automation principal, the controller, or "replaced by a corrected plan"; "who is not recorded" when no record says ([6.2](#62-who-stopped-a-task)) | Red, a filled outline inside a second ring, with `!` |
| `REVIEW_REQUIRED` | A corrected plan for this task is ready and waits for a person to confirm it ([6.4](#64-corrected-plans-that-wait-for-a-person)) and the task is not red | Review required: a corrected plan is waiting for confirmation | Orange, with a dashed ring and `!` |
| `NEEDS_PERSON` | The task waits for a person's decision (`HUMAN_APPROVAL_REQUIRED`, `PUBLICATION_REVIEW_REQUIRED`, or `needs_human`) | The task's usual words | Orange, with a solid ring and `!` |
| `APPROVED_NOT_PUBLISHED` | The task is still in `HUMAN_APPROVAL_REQUIRED` or `PUBLICATION_REVIEW_REQUIRED` and a person's approval is recorded since it got there (SHADOW mode: the approval is a record and the state stays; the rule `attention`, the Review page and `task show` use). A new candidate needs a new decision and is `NEEDS_PERSON` again. `needs_human` is not set | Approved, not published: publication is off in SHADOW mode, so nobody needs to act | Green, with a checked box (`☑`) inside a solid ring |
| `WAITING` | The task is queued or ready and is not held | The task's usual words | A gray dotted outline |
| `DONE` | The task is accepted, or approved and ready for manual publication | The task's usual words | Green, with a check mark |
| `FAILED` | The task failed and the controller has no recorded cause for it | The task's usual words | Red, with `×` |
| `IDLE` | A configured agent (job connection, worker capability) or an approved machine with no live attempt on it | The agent's usual words | Gray |
| `ACTIVE_AGENT` | A worker capability or a machine with at least one live attempt (reserved, handed over or running) | The agent's usual words, and "in use now" | Blue, with a moving dashed ring |
| `UNAVAILABLE` | A configured agent that is unavailable, not checked recently, not known, or a job with no connection assigned | The agent's usual words | A gray dashed outline |
| `UNKNOWN` | Anything the table does not name | State not recognized | Gray, with `?` |

Rules that decide between two conditions:

- **A stop request alone is never `STOPPED`.** `CANCEL_REQUESTED` is `STOP_REQUESTED` or `STOP_UNCONFIRMED`; only the controller's record that the cancellation completed (`CANCELED`) gives `STOPPED`.
- **A red condition wins over a hold.** A stopped task that is also held is `BLOCKED` (or `STOPPED`, and so on), and its words end "Held by a person". `held`, `hold_mode` and `held_since` are always sent as before.
- **A job connection has no attempt of its own in the records**, so a configured connection is `IDLE`, never `ACTIVE_AGENT`. A capability or a machine is `ACTIVE_AGENT` also when the live attempt belongs to work the reader may not read: that the machine is busy is everyone's to know.
- **Attempts** get a condition from their status: `CREATED` is `WAITING`; `DISPATCHING`, `LEASED` and `RUNNING` are `RUNNING`; `SUCCEEDED` is `DONE`; `CANCELED` is `STOPPED`; `DISPATCH_FAILED` and `RESULT_REJECTED` are `FAILED`; `MACHINE_ABANDONED` is `BLOCKED`; `INTERRUPTED` (a person's interruption, the partial work kept) is `STOPPED` (since FC-22.5); anything else is `UNKNOWN`. Their words are the attempt words.
- **A task the reader may not read** has only a `condition`, worked out from its state alone and one of `RUNNING`, `WAITING`, `DONE`, `BLOCKED`, `STOPPED` or `FAILED`. It has no `condition_words`, no cause, no who, no hold, no `badge` and no `pending_plan`. It is never `UNKNOWN`: a state the table does not name is `WAITING` for it.

**A red condition plus a corrected plan.** A task that is `BLOCKED`, `STOP_REQUESTED`, `STOP_UNCONFIRMED`, `STOPPED` or `FAILED` keeps that condition when a corrected plan for it is ready. The plan is added as `"badge": "REVIEW_REQUIRED"`, and `condition_words` gives both
sentences ("Blocked: The worker's result was not accepted. Review required: a corrected plan is waiting for confirmation"). The badge values are `REVIEW_REQUIRED`, `REPLANNING` (a corrected plan is being prepared) and `PLAN_EXPIRED` (it ran out before it was confirmed).

### 6.2 Who stopped a task

A `STOPPED` task carries `stopped_by_kind`, one of `person`, `automation`, `controller`, `replaced` or `unknown`. The words follow it. Nobody is guessed: if the records do not say, the kind is `unknown` and the words say "Stopped (who is not recorded)".

How the kind is found, in this order:

1. The audit row that moved the task to `CANCEL_REQUESTED` (or, failing that, to `CANCELED`) names the intent that was running. If that intent succeeded, it decides: a `work.confirm` is **`replaced`** (confirming a corrected plan stops what remains of the work it continues, "Stopped: replaced by a corrected plan"); otherwise the principal's kind gives `person` (a human principal) or `automation`.
2. Otherwise the newest successful `task.cancel`, `changeset.stop` or `job.cancel` whose target covers the task: the task itself, the set of work that holds it, or the job that owns its request.
3. Otherwise, if the controller itself recorded the stop and no request came before it (a machine declared lost, a remote proof), **`controller`**, "Stopped by the controller".
4. Otherwise `unknown`.

**Names.** `stopped_by`, the principal's id, is sent **only to a reader who may see everyone** (an administrator or the workstation), and then `condition_words` names them ("Stopped by example-person (a person)"). Every other reader, including one with read access to the project, gets the kind alone ("Stopped by a person") and no id. This is
checked by a test that searches the whole answer for the name.

### 6.3 The stop deadline: "Unable to confirm"

A person's stop is a request. The task is `CANCEL_REQUESTED` until the controller has the proof that the worker stopped; then it is `CANCELED`. If the proof never comes (a machine that does not answer, a process that will not exit), the map must not say the work is stopped, and it must not leave "Stop requested" up forever.

The setting `work.stop_unconfirmed_after_seconds` is the deadline: a whole number of seconds from **30** to **3,600**, **120** by default. It is changed like any setting: planned, previewed and stored as a new audited settings version (`forgecommand settings set work.stop_unconfirmed_after_seconds 300` at the workstation command line). Numbers outside the range, text and `true` or `false` are refused with a plain message and nothing is changed.

The age of a stop request is measured from the audit row that moved the task to `CANCEL_REQUESTED`, against the time of the answer (`generated_at`). Younger than the deadline is `STOP_REQUESTED`; at or past it is `STOP_UNCONFIRMED`. **If that row cannot be found, the condition is `STOP_UNCONFIRMED`**: with no evidence, nothing is confirmed. The deadline changes only what is shown. It never changes the task, and the cancellation itself is unchanged: when the proof arrives the task becomes `CANCELED` and shows `STOPPED`.

### 6.4 Corrected plans that wait for a person

When a confirmed plan cannot run, a corrected plan can be asked for (by a person's directions or automatically). The corrected plan then waits for a person to confirm it (`work.confirm`). The map shows that on the task the plan continues:

- `pending_plan.status` is `PLANNING` (being prepared), `READY` (waiting for confirmation) or `EXPIRED` (a ready plan older than its 30 minutes), with `expires_at`. `plan_id` and `request_id` are added only for a reader who may open the request.
- `READY` makes the task `REVIEW_REQUIRED`, or adds `"badge": "REVIEW_REQUIRED"` when the task is red. `PLANNING` adds `"badge": "REPLANNING"` ("A corrected plan is being prepared"). `EXPIRED` adds `"badge": "PLAN_EXPIRED"` ("The corrected plan expired before it was confirmed (plans last 30 minutes)").
- For a set of work, a plan for one member is attached to the stopped task of that member.
- A task the reader may not read gets nothing.

**Where this comes from.** The request records and the plan records are files, not database rows. The controller reads the database in one read transaction first, then, outside it, reads these files with the same readers the Work page uses. The two can differ by a moment (a plan confirmed between the two reads still shows a badge once); the next poll converges. A file that cannot be read gives no badge and is counted in `counts.files_unreadable`; nothing is guessed. Once the request has been looked at again after a plan expired, it goes back to following the earlier plan, so `PLAN_EXPIRED` can disappear without anyone acting.

**Confirming lifts the hold.** If the task the corrected plan continues is held by a person when the plan is confirmed, confirming also lifts that hold, before what remains of the task is stopped (partial work is kept). The audit row `TASK_HOLD_RELEASED` then carries `released_by: plan_confirmation` and the plan id. The plan the person is shown says so before they confirm (see [Confirm or cancel the plan](guides/ask-for-work.md#confirm-or-cancel-the-plan)). The corrected plan's new steps start in the usual way after their prerequisites; no hold is carried over to them. A task with `template_hold` is treated the same way when a person confirms: the hold is lifted, and the audit row also carries the intent id and `lifted_template_high_risk: true` (section 13.10).

### 6.5 Disconnected agents and machines (schema 1.1)

**Since FC-33.3 (decision D-109).** The page shows an agent that is not answering in its own way (a gray dashed card with a plug) and hides it until the person asks. Which agent that is, is decided here, in the controller, from its records,
and never by a client. The answer is the same as before, with one more condition, `DISCONNECTED`, in **schema 1.1**. Schema 1.0 stays exactly what it was: `DISCONNECTED` is closed out of it (the 1.0 schema's list of conditions does not have it),
so a client written against 1.0 keeps working and never sees the new word. A client that wants it asks for it:

```bash
# the answer every client has always had: schema_version "1.0", no DISCONNECTED, identical to before
curl -s -H "Authorization: Bearer $TOKEN" "https://controller.example.test/api/v1/agent-map"

# the same answer with DISCONNECTED (schema_version "1.1"); every other option still works
curl -s -H "Authorization: Bearer $TOKEN" "https://controller.example.test/api/v1/agent-map?schema=1.1"
curl -s -H "Authorization: Bearer $TOKEN" "https://controller.example.test/api/v1/agent-map?schema=1.1&filter=history&since=2026-10-20T00:00:00Z"

# which agents does 1.1 say are disconnected?
curl -s -H "Authorization: Bearer $TOKEN" "https://controller.example.test/api/v1/agent-map?schema=1.1" \
  | jq -r '.nodes[] | select(.condition == "DISCONNECTED") | [.kind, .label, .condition_words] | @tsv'

# anything else is refused with 400 (invalid_intent) and says what to send
curl -s -H "Authorization: Bearer $TOKEN" "https://controller.example.test/api/v1/agent-map?schema=2.0"
```

Only the agents and the machines can be `DISCONNECTED` (a `capability` node and a `machine` node). A job `connection` has no liveness record, so it never is. A silent agent is still in the answer with its edges, `state`, `words` and every other field;
`state` stays `STALE` for a capability and `APPROVED` for a machine, and `condition` and `condition_words` say what the controller decided. In 1.1, a `DISCONNECTED` or `UNAVAILABLE` agent that a live attempt uses has ". Work in progress depends on it" at the end of its `condition_words` (P10-02, ECO-D-071); 1.0 is unchanged. This is the whole of a 1.1 node that is disconnected (the fields that are also in 1.0 are unchanged):

```json schema-1.1
{"id": "machine:machine-2", "kind": "machine", "label": "machine-2", "state": "APPROVED", "words": "An approved machine", "machine_id": "machine-2", "adapter_kind": "SSH",
 "last_contact_at": "2026-10-20T11:57:10+00:00", "condition": "DISCONNECTED", "condition_words": "Disconnected: the controller has not heard from this machine recently"}
```

**The decision table.** The bound for a machine is `DISCONNECTED_AFTER_SECONDS` = the larger of three heartbeats (`3 x 15 s`) and `60 s`, so **60 seconds** (a worker that is waiting for work contacts the controller at least every 30 seconds). The clock allowance is
`CLOCK_SKEW_SECONDS` = **60 seconds**. "Now" is the moment the answer is built. A time with no zone is read as UTC. Each row is one fixture of `tests/test_agent_map_cards.py`.

| # | The agent's record | `condition` in 1.1 | Why |
| --- | --- | --- | --- |
| M1 | Machine `APPROVED`, `last_contact_at` 10 seconds ago | `IDLE` (or `ACTIVE_AGENT`) | Heard from recently. |
| M2 | Machine `APPROVED`, `last_contact_at` exactly 60 seconds ago | `IDLE` (or `ACTIVE_AGENT`) | The bound itself is not disconnected. |
| M3 | Machine `APPROVED`, `last_contact_at` 61 seconds ago | `DISCONNECTED` | Older than the bound. |
| M4 | Machine `APPROVED`, no `last_contact_at` (never heard from) | `UNAVAILABLE` | No evidence either way: shown, never hidden. |
| M5 | Machine `APPROVED`, `last_contact_at` that is not a time | `UNAVAILABLE` | The same: no usable evidence. |
| M6 | Machine `APPROVED`, `last_contact_at` 61 seconds or more in the future | `UNAVAILABLE` | A clock that far ahead is not evidence of contact. |
| M7 | Machine `APPROVED`, `last_contact_at` 60 seconds or less in the future | `IDLE` (or `ACTIVE_AGENT`) | Within the allowance for two clocks that differ a little: counts as heard just now. |
| M8 | Machine `APPROVED`, 600 seconds ago, with a live attempt on it | `DISCONNECTED` | **Precedence: `DISCONNECTED` wins over `IDLE` and `ACTIVE_AGENT`.** A silent machine that is running something is a problem to see. The attempt keeps its own condition (`RUNNING`). **Since P10-02 (ECO-D-071)** `condition_words` then ends with ". Work in progress depends on it", and the page always shows that agent, in red. |
| M9 | Machine `QUARANTINED`, `REFUSED` or `REVOKED`, any contact time | `UNAVAILABLE` | Not approved: decided as before. |
| C1 | Capability, `stale_after` has passed (it was observed, so `state` is `STALE`), whatever `availability` says | `DISCONNECTED` | Its own check has expired. |
| C2 | Capability, `stale_after` is exactly now | `IDLE` (or `ACTIVE_AGENT`) if `AVAILABLE`, else `UNAVAILABLE` | Not yet past. |
| C3 | Capability, `stale_after` missing or not a time, or `observed_at` missing or later than `stale_after` (`state` is `UNKNOWN`) | `UNAVAILABLE` | No evidence of a silence: shown, as before. |
| C4 | Capability, not past `stale_after`, `availability` `AVAILABLE`, nothing running | `IDLE` | As before. |
| C5 | Capability, not past `stale_after`, `availability` not `AVAILABLE` | `UNAVAILABLE` | "Configured but not available" is not the same thing as "not answering". |
| C6 | Capability, past `stale_after`, with a live attempt that uses it | `DISCONNECTED` | The same precedence as M8. |
| K1 | Job connection (any state) | `IDLE` or `UNAVAILABLE` as before | It has no liveness record. |
| V1 | Any of the above asked for with no `schema`, or `schema=1.0` | As before this change (never `DISCONNECTED`) | Schema 1.0 is unchanged. |

A task that is working on a `DISCONNECTED` agent is not hidden and is not changed by it: its `condition` still comes from its own state. The answer carries no extra field for it; the page draws a short stub on the line to the agent that is hidden.
The condition changes nothing else: counts, `truncated` and the other pages (the Status page counts) are unchanged.

**The Controller card is not part of this answer.** The page draws a fixed card for the controller from the state the safety bar already reads (`GET /api/v1/health-summary`). The map answer has no controller node, no controller edge and no controller count,
and the card shows nothing the safety bar does not show the same reader: the same three switches from the same answer, with Online where the bar says Running and Unknown where a switch is missing or unreadable (the bar assumes a value there).

### 6.6 No activity (schema 1.2)

**Since P10-01.** A run that is alive but silent is not drawn as plain Running. In **schema 1.2** the attempt and the task it belongs to get the red condition `NO_ACTIVITY` when the attempt is live (reserved or running), its lease is not suspended, and it has shown no activity for more than 10 minutes
(`stale_after_seconds`). "Activity" is the one rule the capacity route and the Status page also use: the agent's last progress mark, else the worker's last check-in, else the time since the run started; a suspended lease (paused on purpose) never counts. Nothing is guessed: a run whose
start time cannot be read has no last-activity facts. `condition_words` says how long and what to do next: *No activity for N minutes - it may be stuck. Open the task and choose Cancel there to stop it. If Cancel is refused because the run has ended, an administrator can choose Declare the run ended.*

Schemas 1.0 and 1.1 are closed sets that were published before this and never change: in a 1.0 or 1.1 answer a silent run has exactly the condition it always had (`RUNNING`), with its usual words, and none of the last-activity fields. A client that wants `NO_ACTIVITY` asks for it:

```bash
# schema_version "1.2": the 1.1 answer plus NO_ACTIVITY and the last-activity fields; every other option still works
curl -s -H "Authorization: Bearer $TOKEN" "https://controller.example.test/api/v1/agent-map?schema=1.2"

# which runs may be stuck?
curl -s -H "Authorization: Bearer $TOKEN" "https://controller.example.test/api/v1/agent-map?schema=1.2" \
  | jq -r '.nodes[] | select(.condition == "NO_ACTIVITY") | [.kind, .label, .last_activity_at, .condition_words] | @tsv'

# anything that is not 1.0, 1.1 or 1.2 is refused with 400 (invalid_intent)
curl -s -H "Authorization: Bearer $TOKEN" "https://controller.example.test/api/v1/agent-map?schema=1.3"
```

| # | The run | `condition` in 1.0 and 1.1 | `condition` in 1.2 |
| --- | --- | --- | --- |
| N1 | Live attempt, last activity 3 minutes ago | `RUNNING` | `RUNNING` |
| N2 | Live attempt, silent for 24 minutes | `RUNNING` (no activity words) | `NO_ACTIVITY` |
| N3 | The same, with a suspended lease | `RUNNING` | `RUNNING` |
| N4 | Worker silent, the agent reported 3 minutes ago | `RUNNING` | `RUNNING` (`activity_source` `agent`) |
| N5 | Agent silent, the worker checked in just now | `RUNNING` | `NO_ACTIVITY` (`activity_source` `agent`) |
| V1 | Any of the above, no `schema` or `schema=1.0` or `schema=1.1` | As before this change (never `NO_ACTIVITY`) | Schemas 1.0 and 1.1 are unchanged. |

## 7. Edges

Each edge is separate: `kind`, `from`, `to`, plus `bundle` (`"<from>|<to>"`) and `bundle_count` (how many edges in the answer share that `bundle`). The page decides when to draw a count badge.
An edge that concerns a task the reader may read also carries that task's `task_id` and, when the reader may open somewhere that explains it, a `link`: the task's request review page (`/review/rq-...`), else
the Work page's "User attention required" section when the task waits for a person, else no `link`. **Since FC-22.5** the Work page link is given only when that page lists the task for this reader: for a task in a set of work whose members the reader may not all read, there is no `link` (the Work page lists a set only to a reader of every project in it). An edge whose task the reader may not read has neither `task_id` nor `link`.

| `kind` | `from` to `to` | Built from |
| --- | --- | --- |
| `request_plan` | request to plan | The link recorded when a request made a plan. |
| `plan_task` | plan to task | The plan's nodes. |
| `depends_on` | task to the task it waits for | The task dependencies. |
| `planned_by` | the planner job to a plan | The plan's recorded planner identity, **only when it is exactly the id of a connection assigned to the planner job**. Any other name is not guessed at, and the edge is left out. |
| `task_attempt` | task to attempt | The attempt records. |
| `runs_on` | attempt to machine | The lease (or the worker) names an approved machine. Work on the controller's own machine has no edge. |
| `uses` | attempt to capability | The capability claim of the attempt, or the capability recorded on its worker. |
| `reviewed_by` | the reviewer job to a task | One edge for each recorded review by a model reviewer. A review that used no model reviewer is not an edge. |
| `set_task` | set of work to task | The members of the set. |

## 8. Identity fields

For the panel and for hover text. Each appears only when the record has it, and never on a hidden task.

| Field | On | Meaning |
| --- | --- | --- |
| `connection_id`, `connection_ids`, `role` | connection | The first connection assigned to the job, the ordered list, and the job. |
| `endpoint_id` | connection, capability | The Fleet endpoint a local model connection names, or the endpoint of a capability. |
| `capability_id` | capability, attempt | The Fleet worker capability. |
| `model_identity` | connection, capability, attempt | The model as the record names it (data from the record; the controller does not interpret it). |
| `adapter_kind` | connection, capability, machine, attempt | The kind of tool, runtime adapter or machine. |
| `machine_id` | machine, capability, attempt | The machine. |
| `task_id`, `repository_id` | task, attempt (task_id), plan (repository_id) | The task and its project. |
| `attempt_id`, `attempt_number`, `dispatch_id`, `lease_id`, `worker_id` | attempt | The execution instance and the lease and worker it ran under. |
| `request_id`, `plan_id`, `set_id`, `group_id` | request, plan, work_set | The records they stand for. `request_id` is also on a task, for a reader who may open its request (so a page can steer it without guessing). |
| `held`, `hold_mode`, `held_since` | task | Whether a person holds the task (`held`, boolean), the mode of the hold (`FINISH_STEP` or `INTERRUPT`) and when it was set. A hidden task has none of them. See [section 13.3](#133-taskhold-stop-new-steps-from-starting). |
| `template_hold` | task | `true` only on a task that a plan template's confirmation of a HIGH or CRITICAL plan holds (no person held it). The task also carries `plan_id`, the plan an administrator releases with the intent `plan.release_high_risk`; its `words` say it waits for an administrator to release the plan, and the task's own Release (`task.release_hold`) does not lift this hold. A person who confirms a corrected plan for the task lifts it too (section 13.10). Never sent on a hidden task, and never sent as `false`. |
| `last_activity_at`, `last_activity_seconds`, `activity_source`, `stale_after_seconds` (schema 1.2 only) | live attempt (task: `last_activity_at` and `activity_source` while its attempt is reserved or running) | When the run last showed life and how long ago (`last_activity_seconds`, absent when none was recorded: never guessed), whether it came from the agent's own progress (`agent`) or only the worker's check-in (`worker`), and the silence in seconds after which the condition becomes `NO_ACTIVITY` (`stale_after_seconds`). Read-only; a hidden task has none of them. |
| `paused_with_project` | task | **Since FC-31.2.** `true` only while a person has paused the whole work project the task belongs to ([work projects, section 4.6](contracts/work-projects-v1.md#46-pause-resume-end-and-continue-a-project-target-the-project-id)) and the task itself is not held; a waiting task then says "Paused with its work project" in `words` and `condition_words`, and a running one says its work project is paused. A person's hold on the task wins and keeps its own words. Never sent otherwise. |
| `set_state` | work_set | The derived state of the set, only for a reader of every member project. |
| `needs_human`, `cause`, `cause_label` | task | See [section 9](#9-causes-of-stopped-work) and the node table. |
| `anonymous` | task | `true` on a hidden task, and only there. |
| `updated_at`, `created_at`, `started_at`, `completed_at`, `last_contact_at` | various | Times recorded by the controller. |

## 9. Causes of stopped work

A task in a blocked, stopped, failed or similar state carries `cause` and `cause_label`, from the controller's own stopped-work classification of what it recorded (never from what a worker or model said).

| `cause` | `cause_label` |
| --- | --- |
| `PLAN_DEFECT` | The plan cannot run |
| `WORKER_OUTCOME` | The worker's result was not accepted |
| `TEMPORARY` | A temporary problem |
| `CAPABILITY_UNAVAILABLE` | An assigned capability is unavailable |
| `UNKNOWN` | reason unknown |

A cause the classifier does not know is `UNKNOWN`, never invented.

Schemas 1.0, 1.1 and 1.2 are closed sets that never change, so a cause the classifier learned after them is given as the published cause that fits it, and `cause_label` keeps its own words.
The page and the Respond action treat the task as they treat any known cause.

| Classifier cause | `cause` in the answer | `cause_label` |
| --- | --- | --- |
| `SENT_BACK` | `WORKER_OUTCOME` | You sent it back |
| `RUNTIME_SESSION_REUSED` | `WORKER_OUTCOME` | The agent program reused a session id |
| `RUNTIME_WRITE_OUTSIDE_SCOPE` | `WORKER_OUTCOME` | The worker wrote outside its file scope |

`SENT_BACK` is a step a person rejected: it stays in rework and waits for a person to start the next attempt (Respond) or cancel it.

`RUNTIME_SESSION_REUSED` is a step whose agent program gave a session id that was already used on the same machine, so the controller did not trust the run. Check the agent tool (`forgecommand agent-tool status`); a retry starts a new session and works once the agent program gives it a new id.

`RUNTIME_WRITE_OUTSIDE_SCOPE` is a step whose worker asked to write a file outside the file scope the task was given. The runtime refused the write and ended the run, and nothing outside the scope was accepted. A plain retry would ask for the same write, so the page offers a corrected plan instead: narrow the request, or widen the scope with a plan you confirm.

### 9.1 The skill or connection behind `CAPABILITY_UNAVAILABLE`

**Since FC-22.6**, a task whose cause is `CAPABILITY_UNAVAILABLE` also carries `cause_subject`, so the map can say *which* skill or tool connection could not be provided. It is an object with three keys, always all three:

| Key | Type | Meaning |
| --- | --- | --- |
| `kind` | `skill`, `connection` or `folder` | What the stop names. `connection` is a tool connection. `folder` is a shared folder that could not be provided: `id` is the folder grant's id, `name` is the grant's name (at most 60 characters) or `null` when the grant has none (a grant made before schema 95). The page says "Shared folder" and the name, or "Shared folder ID" and the id when there is none. |
| `id` | string | The registry id, for example `release-notes`: the same id the stopped-work card names. |
| `name` | string or null | The name the registry gives it **now** (for example `Release notes`). `null` when the registry no longer has the entry (it was removed after the stop): the id is still given, and the page says the entry is no longer in the registry. |

For example, `{"kind": "skill", "id": "release-notes", "name": "Release notes"}`. The page says **"Skill Release notes (release-notes) is unavailable"** beside the cause label, in the panel, in the hover summary and in
the Respond dialog; with `name` null it says "Skill release-notes (no longer in the registry) is unavailable". The id is the one in the stopped-work card's sentence ("assigned capability unavailable: release-notes"),
and a test compares the two.

- The subject comes from the controller's own record of the stop (the classifier's evidence), and the name from the registry as it is when the map is read, in the same read transaction as everything else.
- It is only on a task **the reader may read**. A hidden task is still only a shape (section 2): no cause, and no subject. No other cause has the field.
- It never holds a digest, a path, package content, a program, an address or a key; only the id and the name of the registry entry.
- The field is **optional and additive**: a reader that does not know it ignores it, and `schemas/agent-map-v1.schema.json` stays version `1.0`.

## 10. Bounds and `truncated`

- At most **500 nodes** and **2,000 edges** are returned, and the answer stays under the 1 MiB response bound every read has.
- Each table is read with its own limit. When a table reaches it, `truncated` is `true` and `counts.tables_limited` names it.
- Selection is by priority: the configured agents and machines first, then work by newest activity. Past a limit the oldest work is left out, `truncated` is `true`, and `counts` says how many nodes and edges were left out.
  An edge whose node was left out is left out too, so every edge in an answer joins two nodes in it.
- `projects` lists at most **500** projects; past that it is cut and `projects_truncated` is `true`. That cut is separate from `truncated`, which is about nodes and edges.

## 11. Errors

Every error uses the controller's usual body: `schema_version`, `error` and a plain `message`.

| Status | `error` | When | What to do |
| --- | --- | --- | --- |
| 400 | `invalid_intent` | A bad `filter`, `since`, `project` or `schema` value. | Read the message: it says what to change. |
| 400 | `invalid_request` | An unknown option, a repeated option, or an option without `=`. | Send only `filter`, `since`, `project` and `schema`, each once. |
| 401 | `unauthenticated` | No valid access token or session. | Sign in or send a valid token. |
| 403 | `forbidden` | The credentials do not include the `read` scope, or the account is blocked. | Use a token that includes `read`. |
| 404 | `not_found` | The `project` is not known to this reader (it may not exist). | Check the project id, or ask for access. |

```json
{"schema_version": "1.0", "error": "invalid_intent", "message": "The history filter needs since, the start of the period, for example since=2026-10-01T00:00:00Z. The period may be at most 90 days."}
```

```json
{"schema_version": "1.0", "error": "not_found", "message": "That project is not known to you."}
```

## 12. Saved layouts

The Agent Map page lets a person drag nodes to where they want them, and remembers the arrangement. That memory is a **saved layout**: presentation data and nothing else. It holds where the person put each node on
their own screen; it never starts, changes or grants anything, and nothing in the controller reads it to decide anything. It has one read and two intents, described here. They are not part of the map answer: the map
(sections 1 to 11) is the same for everyone who may see the same work, and a layout is only ever the reader's own.

### 12.1 What is saved, and whose it is

| Part | Meaning |
| --- | --- |
| Owner | Who the layout belongs to: the **account** of the signed-in person when they have one (so a person sees the same arrangement from every device they own), otherwise the signed-in principal itself (a device that belongs to no account). The controller works the owner out from who is signed in. It is **never a parameter**, so one person can neither read nor write another person's layout; a request that names an owner is refused. |
| Project | The repository id the map was filtered to, or none for the view of all projects. Each project has its own layout. |
| Page | `agent-map` (this page) or `sidebar-folders` (a person's own folders in the sidebar, FC-32.1b; its parts, limits and rules are in [work projects, section 12](contracts/work-projects-v1.md#12-personal-sidebar-folders-fc-321b)). This guide describes the `agent-map` page. |
| Positions | One object that maps a node id (section 6) to `{"x": number, "y": number}`. At most **600** positions and at most **64 KiB** in all; each number is finite and between -100,000 and 100,000. A node id is `<kind>:<record id>` with one of the eight node kinds and a record id of 1 to 250 characters with no spaces or control characters. A `hidden:<n>` id is **refused**: a hidden task's id is new in every answer, so it has no saved position and is always placed automatically. |
| Version | A whole number. It is `0` while nothing is saved, `1` after the first save, and goes up by one with every save. It lets a second window that holds an older arrangement be told so, instead of silently overwriting the newer one. |

A save **replaces** the whole layout of that owner, project and page; a position for a node that is not on the map right now may stay in it (a node can come back), as long as the limits hold. Deleting the layout is
a reset. A settings export does not carry layouts; a database backup does (see [backup and recovery](product/backup-recovery.md)).

### 12.2 Reading your layout

`GET /api/v1/ui-layouts?page=agent-map&project=<repository id>`

Signed in as a person, scope `read`. `page` is required and is `agent-map` or `sidebar-folders` (the folders page answers `folders` instead of `positions` and takes no `project`; see [work projects, section 12](contracts/work-projects-v1.md#12-personal-sidebar-folders-fc-321b)). `project` is optional: leave it out, or leave it empty (`project=`), for the view of all projects. No other option is accepted, and an option may be
given once. The answer is always the reader's own layout, or an empty layout at version 0.

```bash
curl -s -H "Authorization: Bearer $TOKEN" "https://controller.example.test/api/v1/ui-layouts?page=agent-map&project=example/example-project"
```

```json
{
  "schema_version": "1.0",
  "page": "agent-map",
  "project": "example/example-project",
  "positions": {"task:T-a": {"x": 420, "y": 180}, "machine:machine-1": {"x": 900.5, "y": 96}},
  "version": 2,
  "updated_at": "2026-10-20T11:58:12+00:00"
}
```

When nothing is saved (for the view of all projects here), the layout is empty and its version is 0:

```json
{"schema_version": "1.0", "page": "agent-map", "project": null, "positions": {}, "version": 0, "updated_at": null}
```

A project the reader may not read, and a project that does not exist, both give **404** `not_found` with the same words as the map ("That project is not known to you."), so a layout never confirms that a project exists.

### 12.3 Saving: `ui.layout.save`

A save is an intent sent to `POST /api/v1/intents`, like every other write (see [Jobs API](jobs-api.md)). The target is the page, `agent-map`.

| Param | Required | Meaning |
| --- | --- | --- |
| `positions` | yes | The positions to keep, as in section 12.1. It replaces the saved layout. |
| `expected_version` | yes | The version you last read: `0` when nothing is saved. A save is accepted only when this is still the saved version. |
| `project` | no | The repository id, or leave it out for the view of all projects. |

```json
{
  "schema_version": "1.0",
  "intent_type": "ui.layout.save",
  "target": "agent-map",
  "params": {
    "project": "example/example-project",
    "positions": {"task:T-a": {"x": 420, "y": 180}, "machine:machine-1": {"x": 900.5, "y": 96}},
    "expected_version": 2
  },
  "idempotency_key": "ui-0123456789abcdef",
  "issued_at": "2026-10-20T12:00:00Z",
  "expires_at": "2026-10-20T12:05:00Z"
}
```

```json
{
  "schema_version": "1.0",
  "intent_id": "intent-0123456789abcdef0123456789abcdef",
  "intent_type": "ui.layout.save",
  "target": "agent-map",
  "outcome": "SUCCEEDED",
  "idempotent_replay": false,
  "result": {"page": "agent-map", "project": "example/example-project", "version": 3, "positions": 2, "updated_at": "2026-10-20T12:00:03+00:00"}
}
```

The new `version` is the old one plus one: send it as `expected_version` in the next save. Sending the same request again with the same `idempotency_key` returns this answer again (`"idempotent_replay": true`) and
saves nothing twice.

**A stale save is refused with 409.** When another window (or another device of the same person) saved in between, the version you based your save on is no longer the saved one. Nothing is written, and the answer
says so and names the version that is saved. Read the layout again (section 12.2) to see the newer arrangement, then save again if you still want to.

```json
{"schema_version": "1.0", "error": "conflict", "message": "Your layout changed in another window; reload to see it. (The saved layout is at version 3; your save was based on version 2.)"}
```

### 12.4 Resetting: `ui.layout.reset`

The same envelope with the intent `ui.layout.reset`, the target `agent-map` (or `sidebar-folders`, which takes no param and deletes the person's folders and clears the stored "Your projects" choice, so that section reads as open again; see [work projects, section 12](contracts/work-projects-v1.md#12-personal-sidebar-folders-fc-321b)) and the optional param `project`. It deletes the saved layout of that project (or of the view of all projects), so every node goes back to its
automatic place and the version goes back to 0. Resetting a layout that is not saved changes nothing and is not an error.

```json
{
  "schema_version": "1.0",
  "intent_id": "intent-fedcba9876543210fedcba9876543210",
  "intent_type": "ui.layout.reset",
  "target": "agent-map",
  "outcome": "SUCCEEDED",
  "idempotent_replay": false,
  "result": {"page": "agent-map", "project": "example/example-project", "reset": true, "version": 0}
}
```

`"reset": false` means there was nothing to delete. The page's "Reset layout" button sends this intent.

### 12.5 Who may, how big, and what is recorded

- **People only, any scope including `read`; no precondition digest.** A saved layout belongs to a person's own page, so the two intents and the read refuse an automation credential (403: "Saved layouts belong to a person's own page; an automation credential has none. Nothing was saved."), whatever scopes it holds. Both intents change only that person's own presentation, so any signed-in person who is not blocked may send them for themselves; they are not the precondition-digest "human only" decisions. A sign-in that
  holds only the `read` scope may send these two intents (and the self-service account intents), and may send a body of up to 72 KiB for them, but nothing else of that size and no other intent. Only a person's body is read up to that size; an automation token keeps the ordinary limit and is refused before its body is read. A disabled account is refused (403).
- **A project the reader may not read** is 404, for a save and a reset as for a read, with the same words and without confirming that it exists.
- **Bounds.** More than 600 positions, more than 64 KiB, a `hidden:` id, a node id that is not in the grammar, a number that is not finite or is out of range, an unknown param (an owner, for example) and a target
  other than `agent-map` are all **400** `invalid_intent` with a message that says what to change; nothing is stored. The usual intent limits apply (30 actions a minute for a token). The page saves at most once every two seconds.
- **Audited.** Every save and every reset goes through the intent pipeline, so it is recorded like any other intent (accepted or refused, with the principal and the request digest), and the controller adds one audit
  event, `UI_LAYOUT_SAVED` or `UI_LAYOUT_RESET`, in the same transaction. The audit rows say how many positions and which version, never where a node was put. They are routine bookkeeping: the timeline shows them only when asked.
- **Not served everywhere.** Like the map, the layout read is absent from the unauthenticated, read-only loopback listener (404), and so are the page and its files.

| Status | `error` | When | What to do |
| --- | --- | --- | --- |
| 400 | `invalid_intent` | A bad `page`, `project`, `positions` or `expected_version`; an unknown option or param; a repeated option. | Read the message: it says what to change. |
| 401 | `unauthenticated` | No valid access token or session. | Sign in or send a valid token. |
| 403 | `forbidden` | An automation credential (any scopes), a disabled account, or credentials without the `read` scope. | Use a sign-in that may. |
| 404 | `not_found` | The `project` is not known to this reader. | Check the project id, or ask for access. |
| 409 | `conflict` | `expected_version` is not the saved version. | Read the layout again, then save again. |

## 13. Acting on work

The Agent Map page lets a person act on work: **Steer**, **Hold**, **Release hold**, **Release plan** (an administrator only), **Cancel the task**, **Respond** and **Stop the whole set** (its **Declare the run ended** button sends `runtime.declare_ended`, which this section does not describe). None of this is a new kind of write. Each action sends an intent that already
exists, or one of the three that FC-22.3 adds, through the one door every write uses (`POST /api/v1/intents`, see [Jobs API](jobs-api.md)), so it is authorized, audited and recorded exactly like
the same operation from the Work page or the command line. This section is the contract for those intents. The map answer itself (sections 1 to 11) only gained the read fields in sections 6 and 8: it still
does not carry state colors, icons or actions.

| Action on the map | Intent | Target | Scope | People only | Access needed on the project | New? |
| --- | --- | --- | --- | --- | --- | --- |
| Steer | `request.direction` | request id (`rq-…`) | `work:submit` | yes | edit | extended: `attempt_id` |
| Hold | `task.hold` | task id | `task:cancel` | no | edit | **new** |
| Release hold | `task.release_hold` | task id | `task:cancel` | **yes** | edit | **new** |
| Release plan | `plan.release_high_risk` | plan id | `task:cancel` | **yes** | admin: a live admin session, or the workstation (section 13.10) | **new** (ECO-D-242) |
| Cancel the task | `task.cancel` | task id | `task:cancel` | no | edit | extended: `attempt_id`; FC-31.2: `reason`, required for a person |
| Respond | `task.retry_with_directions` | task id | `task:review` | yes | edit | extended: `attempt_id` |
| Stop the whole set | `changeset.stop` | set id (`set-…`) | `task:cancel` | **yes** | edit on **every** member | **new** |

"People only" means an automation principal is refused (403) even if it holds the scope, and the intent needs a `precondition_digest` (section 13.2). All seven are in the dashboard's action list, so a session
lists the ones its scopes allow; the page offers an action only when the session lists its intent.

### 13.1 The attempt a command is aimed at

An **attempt** is one execution of a task, and a node on the map (`attempt_id`). Four intents take an optional `attempt_id` param: `task.cancel`, `task.hold`, `task.retry_with_directions` and `request.direction`.
It names the execution instance the person was looking at when they chose the action; the map sends the id of the node, or of the task's current attempt.

- **Without `attempt_id` nothing changes.** The intent behaves exactly as it did before, so the Work page and the command line are unaffected.
- **With it, the controller refuses the command if that attempt is not current.** The *current* attempt of a task is the one whose number the task records as its latest (`attempt_number` on the map); a task that
  has not started has none. The check is made **twice**: when the controller receives the request (a refusal is **409**, nothing is recorded as accepted), and again **inside the transaction that carries the
  action out**, so an attempt that started in between can never be acted on by mistake. In that rare case the intent is recorded as failed with the same words (`"type": "IntentConflict"`).
- **For `request.direction`**, the attempt must belong to one of the request's tasks (a plain-words refusal otherwise), and the interruption, if asked for (by `interrupt`, or decided by the planner), is limited to
  **that task**. The direction itself still applies to the request, as it does without `attempt_id`: every step that starts from now on is given it. Steering one step never stops another.
- **`attempt_id`** is the id as the controller holds it. Controller-made ids look like `attempt-` followed by a UUID, but the rule the controller applies is only the general one: 1 to 128 characters of
  letters, digits and `. _ : -`, starting with a letter or digit (`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`). Anything else is **400** `invalid_intent`. An id that matches the rule but belongs to no current attempt is refused as in the 409 below.

The words of the refusal are fixed. `<current>` is the task's current attempt, or "no running step" when it has none:

```json
{"schema_version": "1.0", "error": "conflict", "message": "This command was for attempt attempt-0f8e1c52-3b0a-4d7e-9c1d-5a6b7c8d9e0f, but the task has moved on to attempt attempt-7d2c9a41-65be-4f08-a3c9-1b2e3f4a5b6c. Nothing was done. Look at the task again and decide."}
```

### 13.2 Reading the facts first: `attempt_id` on the precondition read

`GET /api/v1/intents/precondition?type=<intent>&target=<target>[&attempt_id=<attempt id>]`

Every action that is a person's decision needs a `precondition_digest`: the digest of the facts the person looked at, so that a decision is bound to the exact state they saw. The read returns the facts and their
digest. This package adds one optional query parameter, **`attempt_id`**. It is accepted only for the four intents above (any other `type` gets **400** `invalid_intent`, and so does an id that is not in the form
of an attempt id), and it goes into the facts as `attempt_id`, so the digest is bound to the attempt the person was looking at:

```bash
curl -s -H "Authorization: Bearer $TOKEN" "https://controller.example.test/api/v1/intents/precondition?type=task.cancel&target=T-a&attempt_id=attempt-0f8e1c52-3b0a-4d7e-9c1d-5a6b7c8d9e0f"
```

```json
{
  "schema_version": "1.0",
  "intent_type": "task.cancel",
  "target": "T-a",
  "required": false,
  "precondition_digest": "65b7ac58b4c8dee2f18dbd81563aa2cb5f5afb8346d04fcbc1af4da907b7db3f",
  "facts": {
    "task_id": "T-a",
    "state": "RUNNING",
    "current_attempt": 1,
    "current_attempt_id": "attempt-0f8e1c52-3b0a-4d7e-9c1d-5a6b7c8d9e0f",
    "result_commit_sha": null,
    "verified_candidate_sha": null,
    "attempt_id": "attempt-0f8e1c52-3b0a-4d7e-9c1d-5a6b7c8d9e0f"
  }
}
```

What the facts now carry:

| Facts of | New | Meaning |
| --- | --- | --- |
| `task.cancel`, `task.hold`, `task.release_hold` (and the other task decisions) | `current_attempt_id` | The task's current attempt, or `null`. |
| the same | `held` | Present only while the task is held: the number of the hold on record. A task held, released and held again has a different number, so a release is bound to the hold the person saw. |
| `task.retry_with_directions` | `current_attempt_id` | As above. |
| `request.direction` | `running_attempts` | An object from the id of each running task of the request to its current attempt id. |
| the four intents, when the read named one | `attempt_id` | The attempt asked about. |

**Transitional note.** Because the facts gained `current_attempt_id`, a precondition digest read **before this release** for `task.cancel`, `task.retry_with_directions` or `request.direction` no longer matches and is refused (**412**) after it. Read the facts again and resend.

**A digest read for one attempt is refused with 412 once another attempt starts**, because `current_attempt_id` (or `running_attempts`) is no longer what it was. The two refusals are different and the person is
told which: **412** says *the facts you read are out of date, read them again*; **409** says *the attempt you named is not current*. A request that carries a fresh digest read for an attempt that has since been
replaced is bound to the old attempt and so gets 409. A reader may read the facts only for work they may read; for work they may not read the answer is the usual "not shared" refusal.

```json
{"schema_version": "1.0", "error": "precondition_failed", "message": "T-a changed since this request was prepared, so nothing was done. Look at its current state, then send the request again with precondition_digest 65b7ac58b4c8dee2f18dbd81563aa2cb5f5afb8346d04fcbc1af4da907b7db3f if it is still what you want."}
```

### 13.3 `task.hold`: stop new steps from starting

A **hold** is a controller-level dispatch control. No worker adapter can pause a running agent, so the controller does not pretend to: while a task is held it **never gets a new attempt**. The check is made in the
controller's own funnel, at every point a task can start (the scheduling passes, a direct dispatch, the reuse of a prepared attempt, remote dispatch), and again inside the write transaction that creates an attempt.
A held task that has not started stays where it is (queued or ready) and reports **"Waiting: held by a person"** (code `HELD`) wherever a waiting task is described. It leaves no deferred-dispatch noise in the audit
trail. The emergency stop, pause and drain are separate and unchanged. Cancel works on a held task. A task that ends (accepted, ready for manual publication, canceled or failed) keeps its hold on record as history
and is no longer held.

"No new step starts" means **no new worker starts for the task**. The hold is therefore also checked where the environment execution saga prepares an environment node (the node is reported as blocked with the
reason `HELD_BY_PERSON` and "Waiting: held by a person", nothing is created, and the next advance after the release starts it) and where a documentation worker would be dispatched
(`forgecommand dispatch-docs` is refused with the same words, the documentation job stays queued and nothing is recorded as a failure; dispatch it again after the release). **Integration jobs are outside the
hold**: after a step is accepted, integration is controller git work with no worker, so a hold does not stop it.

See [What only the command line does](guides/administer-from-the-cli.md#what-only-the-command-line-does).

| Param | Required | Meaning |
| --- | --- | --- |
| `mode` | no | `FINISH_STEP` (the default): a step that is running now finishes, and nothing that follows it (the next step after its result, a retry, rework) starts. `INTERRUPT`: the existing interruption runs, which cancels the running attempt and **keeps its partial work**; the task goes back to the queue and **stays held**. |
| `reason` | no | Plain words, at most **500** characters, kept in the audit record. |
| `attempt_id` | no | The attempt the person looked at (section 13.1). |

```json
{
  "schema_version": "1.0",
  "intent_type": "task.hold",
  "target": "T-a",
  "params": {"mode": "INTERRUPT", "reason": "wait for the design decision", "attempt_id": "attempt-0f8e1c52-3b0a-4d7e-9c1d-5a6b7c8d9e0f"},
  "idempotency_key": "ui-1a2b3c4d5e6f7a8b",
  "issued_at": "2026-10-20T12:00:00Z",
  "expires_at": "2026-10-20T12:05:00Z"
}
```

```json
{
  "schema_version": "1.0",
  "intent_id": "intent-0123456789abcdef0123456789abcdef",
  "intent_type": "task.hold",
  "target": "T-a",
  "outcome": "SUCCEEDED",
  "idempotent_replay": false,
  "result": {
    "task_id": "T-a",
    "held": true,
    "already_held": false,
    "mode": "INTERRUPT",
    "interrupted": true,
    "message": "Held. The running step was interrupted and its partial work is kept. The task is queued and starts again, with a new attempt, after you release the hold."
  }
}
```

- **The hold is recorded first.** It is on record before any interruption starts, so nothing can start in between. If the step cannot be interrupted (nothing is running, it is not running under a worker of
  this controller, or its machine has not confirmed the stop yet), the hold **still stands** and `message` says why, in plain words, with `"interrupted": false`.
- **Holding a task that is already held** is a no-op: `"already_held": true`, nothing is written, and the message says so. **An ended task is refused**: the outcome is `FAILED` (HTTP 422) with "Task … has already ended …".
- **No digest is needed**, because holding stops nothing that is running unless you choose `INTERRUPT`, and releasing is people-only. It has the access and the scope of canceling the task, so an automation principal that
  holds `task:cancel` may hold a task; it cannot release one.

### 13.4 `task.release_hold`: let the task start again

| Param | Required | Meaning |
| --- | --- | --- |
| `reason` | no | At most 500 characters, kept in the audit record. |

**People only.** A hold set by a person is lifted only by a person: an automation principal is refused with **403** even if it holds `task:cancel` and even if it set the hold itself. The request needs a
`precondition_digest` (read the facts first, section 13.2) and is refused with 412 if the task was released and held again since.

```json
{
  "schema_version": "1.0",
  "intent_type": "task.release_hold",
  "target": "T-a",
  "params": {"reason": "the design is decided"},
  "idempotency_key": "ui-2b3c4d5e6f7a8b9c",
  "precondition_digest": "65b7ac58b4c8dee2f18dbd81563aa2cb5f5afb8346d04fcbc1af4da907b7db3f",
  "issued_at": "2026-10-20T12:01:00Z",
  "expires_at": "2026-10-20T12:06:00Z"
}
```

```json
{
  "schema_version": "1.0",
  "intent_id": "intent-1123456789abcdef0123456789abcdef",
  "intent_type": "task.release_hold",
  "target": "T-a",
  "outcome": "SUCCEEDED",
  "idempotent_replay": false,
  "result": {"task_id": "T-a", "held": false, "released": true, "message": "The hold is released. The next scheduling pass starts the task as it would have before."}
}
```

Releasing starts nothing by itself: the next maintenance pass picks the task up exactly as it would have. Releasing a task that is not held is a no-op (`"released": false`, "This task was not held, so nothing
changed."). An automation principal's refusal:

```json
{"schema_version": "1.0", "error": "forbidden", "message": "task.release_hold is a human decision (approving changed work or publication, or restoring dispatch authority), so it needs a human principal. Automation principals cannot do this; ask a person to do it."}
```

### 13.5 `task.cancel`, `task.retry_with_directions` and `request.direction` with an attempt

These keep every rule, parameter and answer they had; the only addition is the optional `attempt_id` of section 13.1. The map's **Stop** sends `task.cancel` with the attempt id and no other param:

```json
{
  "schema_version": "1.0",
  "intent_type": "task.cancel",
  "target": "T-a",
  "params": {"attempt_id": "attempt-0f8e1c52-3b0a-4d7e-9c1d-5a6b7c8d9e0f"},
  "idempotency_key": "ui-3c4d5e6f7a8b9c0d",
  "issued_at": "2026-10-20T12:02:00Z",
  "expires_at": "2026-10-20T12:07:00Z"
}
```

```json
{
  "schema_version": "1.0",
  "intent_id": "intent-5123456789abcdef0123456789abcdef",
  "intent_type": "task.cancel",
  "target": "T-a",
  "outcome": "SUCCEEDED",
  "idempotent_replay": false,
  "result": {
    "task_id": "T-a",
    "attempt_id": "attempt-0f8e1c52-3b0a-4d7e-9c1d-5a6b7c8d9e0f",
    "state": "CANCELED",
    "worktree_preserved": true,
    "worktree": "/var/lib/example-controller/worktrees/example-project/T-a/attempt-1",
    "partial_state": {"head_sha": "be1733d36f66b70aa7bdf6852600cbaf44cfac3b", "staged_diffstat": "", "status_porcelain": "", "unstaged_diffstat": ""},
    "result_capture": {"exists": false, "path": "/var/lib/example-controller/results/T-a/attempt-1.json", "size_bytes": 0}
  }
}
```

The cancellation records the attempt check in the same transaction that records the cancellation. The work already produced is kept, as for any cancellation (`worktree_preserved`). A stop of work that
has not started (queued) answers with the state `CANCELED` and no worktree.

**Respond** sends `task.retry_with_directions` (people only, a digest, 1 to 1,000 characters of `directions`). The controller still chooses between a new attempt of the same plan and a corrected plan from the
recorded cause, and `result.action` says which (`SAME_PLAN` or `REPLAN`). A stop whose cause the controller did not record is refused with the controller's own words, whatever the page does:

```json
{
  "schema_version": "1.0",
  "intent_type": "task.retry_with_directions",
  "target": "T-c",
  "params": {"directions": "Keep the change small and leave the public names alone.", "attempt_id": "attempt-7d2c9a41-65be-4f08-a3c9-1b2e3f4a5b6c"},
  "idempotency_key": "ui-4d5e6f7a8b9c0d1e",
  "precondition_digest": "a126565591ad01c856ba7851095a24ecbadf5ca0c13735e2c74522c3287b1b70",
  "issued_at": "2026-10-20T12:03:00Z",
  "expires_at": "2026-10-20T12:08:00Z"
}
```

```json
{
  "schema_version": "1.0",
  "intent_id": "intent-2123456789abcdef0123456789abcdef",
  "intent_type": "task.retry_with_directions",
  "target": "T-c",
  "outcome": "SUCCEEDED",
  "idempotent_replay": false,
  "result": {"task_id": "T-c", "action": "SAME_PLAN", "for_attempt": 2, "message": "A new attempt is queued with your directions. The checks and the files it may change are exactly as planned."}
}
```

**Steer** sends `request.direction` (people only, a digest, `direction` of up to 20,000 characters, optional `interrupt`, `document_ids` and `send_anyway` as before). With an `attempt_id` it is the direction of
section 13.1: it applies to the request, and any interruption is limited to the task of that attempt.

```json
{
  "schema_version": "1.0",
  "intent_type": "request.direction",
  "target": "rq-0123456789abcdef",
  "params": {"direction": "Use the existing helper instead of adding a new one.", "interrupt": true, "attempt_id": "attempt-0f8e1c52-3b0a-4d7e-9c1d-5a6b7c8d9e0f"},
  "idempotency_key": "ui-5e6f7a8b9c0d1e2f",
  "precondition_digest": "da7065ccd54fe6cfaca4b47af31b85bc8be9b8348caa58e0cc2a5c2d1a86f813",
  "issued_at": "2026-10-20T12:04:00Z",
  "expires_at": "2026-10-20T12:09:00Z"
}
```

```json
{
  "schema_version": "1.0",
  "intent_id": "intent-3123456789abcdef0123456789abcdef",
  "intent_type": "request.direction",
  "target": "rq-0123456789abcdef",
  "outcome": "SUCCEEDED",
  "idempotent_replay": false,
  "result": {
    "request_id": "rq-0123456789abcdef",
    "direction_id": "dir-1854559fbf8d4907",
    "sequence": 1,
    "decision": "interrupt",
    "decided_by": "person",
    "reason": "you asked to interrupt the running step",
    "route": null,
    "interrupted": ["T-a"],
    "restarted": ["T-a"],
    "message": "The step was started again as a new attempt of the same task, with this direction (a running step is stopped first; what it did so far is kept). The plan and the task's checks are unchanged."
  }
}
```

### 13.6 `changeset.stop`: stop every unfinished step of a set

For work across a group's repositories, the steps of a set are decided together; they can also be **stopped together**. This is a separate intent and a separate, labeled button, never the same as stopping one task.

| Param | Required | Meaning |
| --- | --- | --- |
| `reason` | yes (a person) | 1 to 500 characters, no password, key or token. Shown in the Status log and kept in the audit record. A person's intent without it is refused with the code `reason_required` (field `reason`) and nothing is stopped. |

- **Target** is the set id (`set-…`). **Scope** `task:cancel`. **People only**, with a `precondition_digest`.
- **The facts are the preview.** The read (section 13.2, without `attempt_id`) returns `set_id`, the set's `state`, and `steps`: **every step of the set that has not ended**, each with its `task_id`,
  `repository_id`, `state` and `current_attempt_id`. A person sees exactly this list before confirming, and the confirmation is refused with 412 if a step ended or moved on since.
- **Access.** The level that canceling a task needs (edit) on **every repository the set was planned for** (the members as they were when the work was asked for). A group grants nothing of its own, and being the asker of the work adds nothing.
- **What it does.** It cancels each step that has not ended, one after another in the order of the facts, with the cancellation `task.cancel` uses, so the work already produced is kept. It **never stops halfway
  silently**: the answer lists what was stopped and what could not be, with the reason; the other steps are still stopped.

```json
{
  "schema_version": "1.0",
  "intent_type": "changeset.stop",
  "target": "set-0123456789abcdef",
  "params": {"reason": "the plan was wrong"},
  "idempotency_key": "ui-6f7a8b9c0d1e2f3a",
  "precondition_digest": "0b1c2d3e4f5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0",
  "issued_at": "2026-10-20T12:05:00Z",
  "expires_at": "2026-10-20T12:10:00Z"
}
```

```json
{
  "schema_version": "1.0",
  "intent_id": "intent-4123456789abcdef0123456789abcdef",
  "intent_type": "changeset.stop",
  "target": "set-0123456789abcdef",
  "outcome": "SUCCEEDED",
  "idempotent_replay": false,
  "result": {
    "set_id": "set-0123456789abcdef",
    "stopped": ["T-a", "T-b"],
    "could_not_stop": [{"task_id": "T-c", "repository_id": "example/second-project", "reason": "the machine running it did not answer"}],
    "outcomes": [
      {"task_id": "T-a", "repository_id": "example/example-project", "outcome": "STOPPED", "state": "CANCELED"},
      {"task_id": "T-b", "repository_id": "example/example-project", "outcome": "STOPPED", "state": "CANCELED"},
      {"task_id": "T-c", "repository_id": "example/second-project", "outcome": "NOT_STOPPED", "reason": "the machine running it did not answer"}
    ],
    "complete": false,
    "message": "2 of 3 steps were stopped. 1 could not be stopped; each is listed with its reason, and the work already produced is kept. Look at those steps and stop them one by one."
  }
}
```

`complete` is `true` when every step was stopped. A set whose steps have all ended answers `"stopped": []` and "Every step of this set had already ended, so there was nothing to stop."

### 13.7 What is recorded

Every action goes through the intent pipeline, so it is recorded as accepted or refused, with the principal and the request digest. The controller adds its own event in the same transaction, and the usual rows of
the operation itself follow. The sequence of event types is the same whether the action came from the map, the Work page or the command line; the map's envelope differs only by `attempt_id`.

| Action | Audit events, in order |
| --- | --- |
| Hold | `INTENT_ACCEPTED`, `TASK_HELD`, then (for `INTERRUPT`) `ATTEMPT_INTERRUPTED` and the state changes, `INTENT_COMPLETED` |
| Release hold | `INTENT_ACCEPTED`, `TASK_HOLD_RELEASED`, `INTENT_COMPLETED` |
| Release plan | `INTENT_ACCEPTED`, then from a web session `STEP_UP_USED`, then one `TASK_HOLD_RELEASED` for each released task and `PLAN_HIGH_RISK_RELEASED` for the plan, `INTENT_COMPLETED` |
| Stop the whole set | `INTENT_ACCEPTED`, the cancellation rows of each step, `CHANGESET_STOPPED` (with the outcome of each step), `INTENT_COMPLETED` |
| Cancel the task, Respond, Steer | The rows they always wrote |

The holds themselves are the append-only ledger `task_hold_events` (schema 65): who held or released a task, when, in which mode and why. Nothing edits or deletes a row. The timeline describes `TASK_HELD`,
`TASK_HOLD_RELEASED` and `CHANGESET_STOPPED` in plain words.

### 13.8 Errors of the actions

| Status | `error` | When | What to do |
| --- | --- | --- | --- |
| 400 | `invalid_intent` | A bad param (a `mode` other than the two, a reason that is too long, an `attempt_id` that is not an attempt id), `attempt_id` on an intent that does not take it, or a target that is not the right kind of id. | Read the message: it says what to change. |
| 401 | `unauthenticated` | No valid sign-in. | Sign in again. |
| 403 | `forbidden` | The scope is missing, the person's level on the project (or on a member of the set) is too low, or an automation principal sent a people-only intent. | Use a sign-in that may, or ask for access. |
| 409 | `conflict` | The attempt named is not current (section 13.1). | Look at the task again. |
| 412 | `precondition_failed` | The facts the digest was read from have changed. | Read the facts again and decide again. |
| 422 | (outcome `FAILED`) | The controller could not do it: an ended task cannot be held; an unknown cause cannot be responded to; and the like. The `error.message` says what, and nothing was done. | Read the message. |

### 13.9 The command line

**Since FC-22.6** every action of the map has a command. Each command sends the intent of the table above as the local operator, through the same door as `task cancel` (the controller's own intent service as the
person who owns its state directory), so the audit rows are the same as the map's and the Work page's (a test compares the sequences of event types, section 14). Nothing here is a new intent.

| Action | Command | Intent | Notes |
| --- | --- | --- | --- |
| Hold | `forgecommand task hold TASK_ID [--interrupt] [--attempt ATTEMPT_ID]` | `task.hold` | `--interrupt` sends `mode` `INTERRUPT`; without it the running step finishes (`FINISH_STEP`). `--attempt` is the `attempt_id` of section 13.1: refused when it is no longer the current one. |
| Release hold | `forgecommand task release-hold TASK_ID` | `task.release_hold` | A person's decision. |
| Release plan | `forgecommand plan release-hold PLAN_ID --reason WORDS [--confirm DIGEST]` | `plan.release_high_risk` | Without `--confirm` it prints the held tasks and the exact command, changes nothing and exits with status 4. The workstation needs no step-up. |
| Steer | `forgecommand requests direction REQUEST_ID --text WORDS [--attempt ATTEMPT_ID]` | `request.direction` | `--text` is the `direction`. The planner decides what the direction means on a thread of the command, so the command waits for that decision (up to about two and a half minutes) and prints it; the direction is recorded either way. |
| Stop | `forgecommand task cancel TASK_ID --reason WORDS` | `task.cancel` | `--reason` is the `reason` a person gives (since FC-31.2; a terminal asks for it when it is left out). |
| Respond | `forgecommand task retry-with-directions TASK_ID --directions WORDS` | `task.retry_with_directions` | As before. |
| Stop the whole set | `forgecommand changeset stop SET_ID [--reason WORDS] [--plan \| --confirm DIGEST]` | `changeset.stop` | A person's decision; several things stop, so it is confirmed (below). `--reason` is the `reason` (1 to 500 characters, required to stop). |

**Who may run them (FR-11).** `task hold` and `task cancel` are not people-only, so the local command line passes them. `task release-hold`, `requests direction` and `changeset stop` are **people-only** intents, and for those the local command line is accepted as a person only while the configured worker transport is `acp` (sandboxed workers): a process of the same user is not necessarily a person while the legacy `herdr-tui` worker, which can run a shell as that user, is configured. Under any other transport (or when it cannot be determined) the command is refused, exit code 1, nothing is changed, with the words "... needs a human decision, but the configured worker transport is 'herdr-tui', and that transport can run a worker shell as your own user, so this command line cannot prove a person is present. Use a human access token over the authenticated API, or switch omp_execution.transport to \"acp\" (sandboxed workers) and restart the controller." The same intents from the map or the Work page, with a human access token, are unaffected. This is the same rule that already applies to `task approve`, `task reject` and `changeset approve`; the commands do not widen it.

`requests` is the existing command group for the requests of the dashboard's Your requests (`requests clear`, `requests restore`); `requests direction` adds a direction to a request that is in progress.

**Stopping a set from the command line** follows the confirmation rule of the other commands that change several things at once (the skill and tool-connection commands): you are shown the list first, and there is
no `--yes`.

- In a terminal, the command prints the same list of unfinished steps that the map's dialog shows (task, project and state) and asks `Stop these N steps? [y/N]`. Only `y` or `yes` stops them.
- `--plan` prints that list and the **digest** of exactly that list (the precondition digest of section 13.2), and stops there. Nothing is stopped.
- `--confirm DIGEST` stops the steps without asking, for a script. It is refused ("not what that plan listed ... Make a new plan") if any step moved on or ended since the plan was made, and refused if the digest is not 64
  hexadecimal characters. `--plan` and `--confirm` cannot be given together.
- `--reason WORDS` is the `reason` (1 to 500 characters, shown in the Status log and kept in the audit record). A terminal asks for it after the y/N when it is left out; without a terminal and without `--reason` the command refuses with `CHANGESET_REASON_REQUIRED` and stops nothing. `--plan` needs none.
- Without a terminal and without `--confirm`, the command refuses and stops nothing. A set whose steps have all ended says there is nothing to stop.

```text
$ forgecommand changeset stop set-0123456789abcdef --plan
$ forgecommand changeset stop set-0123456789abcdef --confirm 3f0c...(the 64-character digest the plan printed) --reason "the plan was wrong"
```

The refusals are in plain words and use the same exit code as every refusal (1): an attempt that is not the current one ("moved on"), a principal that is not a person for a people-only intent, a request or set that is not
known, and a direction with no words.

### 13.10 `plan.release_high_risk`: release a plan that a template held

A plan template can confirm a plan whose risk is HIGH or CRITICAL. The controller then holds every task of the plan, and the map marks each one with `template_hold` and its `plan_id` (section 8). An
administrator lifts that hold for the whole plan at once with this intent. The target is the plan id. The hold on one task also ends when a person confirms a corrected plan for that task (section 6.4):
the audit row `TASK_HOLD_RELEASED` then carries `released_by: plan_confirmation`, the plan id, the intent id and `lifted_template_high_risk: true`. A plan template never confirms a corrected plan, an
automation principal never lifts this hold, and `task.release_hold` refuses it.

| Param | Required | Meaning |
| --- | --- | --- |
| `reason` | yes | 1 to 500 characters, kept in the audit record. A reason that looks like a password, key or token is refused. |
| `step_up` | from a web session | The proof from `POST /api/v1/step-up` with `{"purpose": "plan.release_high_risk", "target": "<the precondition_digest>"}` and the account's password or authenticator code. It works once and lasts 2 minutes. |

**Administrators only, and people only.** A web session needs a live admin session; anyone else is refused with **403**, and so is an automation principal. The request needs a `precondition_digest`: the
facts are the plan's held tasks, so a release prepared against one state is refused with 412 when a task was released, held again or finished since. A task that a person held on top of the template's hold
stays held. A plan with nothing held is a no-op (`"released": false`).

```json
{
  "schema_version": "1.0",
  "intent_type": "plan.release_high_risk",
  "target": "plan-1",
  "params": {"reason": "the risk was reviewed with the project owner", "step_up": "<the proof>"},
  "idempotency_key": "ui-7e8f9a0b1c2d3e4f",
  "precondition_digest": "9a1c0e7b55d24f3e8b6a7c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b",
  "issued_at": "2026-10-20T12:03:00Z",
  "expires_at": "2026-10-20T12:08:00Z"
}
```

```json
{
  "schema_version": "1.0",
  "intent_id": "intent-6123456789abcdef0123456789abcdef",
  "intent_type": "plan.release_high_risk",
  "target": "plan-1",
  "outcome": "SUCCEEDED",
  "idempotent_replay": false,
  "result": {"plan_id": "plan-1", "released": true, "released_task_ids": ["T-a", "T-b"], "message": "The hold on 2 tasks of this high-risk plan is released. The next scheduling pass starts them as it would have before.", "reauthenticated_by": "password", "step_up_id": "su-0123456789abcdef"}
}
```

If the release fails after the proof was checked, the proof is still spent and the answer says so: read the plan again, confirm and release it. See [Project controls](guides/project-controls.md) for the full rule.

## 14. Scope and acceptance

The read model carries the evidence (raw states, words, causes, identities, whether a task is held, and since FC-22.4 the `condition` of each node) and **does not carry colors, icons or actions**. The page maps a condition to a color, a shape and an icon; the actions of section 13 are sent by the
page and are not part of the map answer. The list below gives the five packages the stage was built in (FC-22.1 to FC-22.5) and three later changes:

- the read model and this route are FC-22.1;
- the Agent Map page and its saved layout are FC-22.2 ([The Agent Map](guides/agent-map.md) and section 12); they add no data to the map answer;
- the actions on the map and the hold are FC-22.3 (section 13);
- the state table (section 6.1), the review state, lifting a hold when a corrected plan is confirmed, and the "Unable to confirm" deadline are FC-22.4;
- the acceptance suite, the user guide and this section are FC-22.5. It also closed four gaps the suite found (below);
- FC-22.6 closed the four follow-ups the stage left open: the unavailable skill is named (`cause_subject`, section 9.1), the project picker lists every readable project (`projects`, section 5), a selected node can be moved with
  the arrow keys ([The Agent Map](guides/agent-map.md#saved-layouts)), and the command line has hold, release, direction and stop of a set (section 13.9).
- FC-33.3 (D-109) made every node a card and added the condition `DISCONNECTED` in **schema 1.1** (`?schema=1.1`, [section 6.5](#65-disconnected-agents-and-machines-schema-11)); schema 1.0 is unchanged. The Controller card is drawn by the page and is not in the answer.
- P10-01 added the condition `NO_ACTIVITY` and the last-activity fields in **schema 1.2** (`?schema=1.2`, [section 6.6](#66-no-activity-schema-12)); schemas 1.0 and 1.1 are unchanged.

**Acceptance.** One test (or a small class) for each observable criterion of the design, all through the real service (a real controller and database, the HTTP read and the intent pipeline, with fake runtimes):

| Criterion | Test class in `tests/test_agent_map_acceptance.py` |
| --- | --- |
| A1 Every state of the table is reproducible with fakes (all seventeen conditions of schema 1.0 and the three corrected-plan badges, over HTTP) | `A1EveryStateIsReproducible` |
| A2 Steering gives an orange node only on a re-plan, and only for the steered task | `A2SteeringTurnsOneNodeOrangeOnlyOnAReplan`, `A2SteeringAMemberOfASet` |
| A3 Approval of revision N is refused after revision N+1 exists | `A3AnOlderRevisionCannotBeApproved` |
| A4 Stop shows its three stop states against a runtime that exits late or never | `A4TheThreeStopStates` |
| A5 Red nodes show the cause words of the stopped-work summary | `A5RedNodesSpeakTheStoppedWorkWords` |
| A6 Respond reaches the handlers the Work page reaches | `A6RespondReachesTheWorkPageHandlers` |
| A7 Red and orange at once render both | `A7RedAndOrangeAtOnce` |
| A8 A stopped task whose capability, machine or skill is unavailable is red, names what it can name, and a response is allowed | `A8AnUnavailableDependencyIsNamed` |
| A9 Every edge's task link opens the right task | `A9EveryEdgeLinkOpensItsTask` |
| A10 Capability assignment is listed in the panel | `A10CapabilityAssignmentIsInThePanel` |
| A11 The layout, saved per account and project, survives a restart | `A11TheLayoutSurvivesARestart` |
| A12 Map, command line and Work page write the same audit rows | `A12SameAuditRows`, `A12SameAuditRowsForASet` |

**What the suite changed in the product (FC-22.5).** Each is small and has a test that fails without it:

- A re-plan decided for a direction aimed at one step is prepared for **that** step; before, it was prepared for the first unfinished step of the request, so a sibling could turn orange.
- The `current` filter keeps the last attempt of a task that stopped or waits to start again, so the machine and capability it used can be named; a machine that is no longer approved is then drawn, in words.
- The attempt status `INTERRUPTED` is `STOPPED` with its own words (it was `UNKNOWN`).
- A set of work that waits for a decision links to the Work page only for a reader of every project in it.

**Differences from the literal wording of the criteria, kept on purpose.** (1) An unknown cause is "reason unknown" on the map and "The cause is not recorded" on the stopped-work card: the design says the map shows "reason unknown"; both carry the cause `UNKNOWN`
and neither guesses. (2) After a response, a task whose agent is still down waits ("Ready: waiting for a worker") instead of staying red, because the controller queues it and refuses to start it on an agent that is down; a task whose cause is a skill
that cannot be provided stays red through every response. (3) The map names an unavailable agent (a capability, machine or job connection node). Until FC-22.6 it did not name the skill behind "An assigned capability is unavailable"; since FC-22.6 it does, through `cause_subject` (section 9.1).
(4) The Work page has no control for the hold, its release or the stop of a set: the map and, since FC-22.6, the command line are where they are offered (section 13.9).

See also: [The Agent Map](guides/agent-map.md) (the page), [Project controls](guides/project-controls.md) (who may act from the map), [Validation](validation.md).
