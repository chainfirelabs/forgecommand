# Activity API

`GET /api/v1/activity` answers one question for a **hub**: **is this controller up, and how busy is it?** It returns the version, the rollout mode, the database's health, the three safety
switches and a handful of **counts**, and nothing else. It never names a task, request, project, account, machine or endpoint, never gives an identifier or a subject, and never shows an
address, **whoever asks**. It is read-only: asking changes nothing, starts nothing and contacts nothing outside the controller's own records.

A *hub* here is any service that watches several products from one place and polls each of them (for example, a status board for a household or a lab). The hub's side is not part of ForgeCommand;
this document is only the contract for what ForgeCommand answers.

All examples use neutral names: the automation principal `example-hub` and a controller at `https://controller.example.test`. Replace them with your own.

This is **not** the per-attempt feed `GET /api/v1/attempts/<attempt id>/activity` (and its `/stream`), which shows one attempt's progress to a signed-in reader with the `read` scope. The two share
a word and nothing else: this route takes no identifier and answers counts for the whole deployment.

Contents: [1 Who may read it](#1-who-may-read-it) · [2 Issuing a hub token](#2-issuing-a-hub-token) · [3 Asking](#3-asking) · [4 The answer, field by field](#4-the-answer-field-by-field) ·
[5 What each count means](#5-what-each-count-means) · [6 Privacy](#6-privacy) · [7 Bounds and errors](#7-bounds-and-errors) · [8 Cross-origin use](#8-cross-origin-use) · [9 Versioning](#9-versioning)

## 1. Who may read it

- A principal holding the **`hub:read`** scope. It is a narrow scope made for a hub: with **only** `hub:read`, a principal may read `GET /api/v1/activity` and `GET /health`, and **nothing else**.
  Every other route answers **403** in plain words, and every write (any `POST`, and any other method) is refused. The scope is for an **automation principal** only: a token for a person is refused it.
- A principal with the **`read`** scope (a person on the dashboard or with a token, or an automation principal with `read`) may read it too. It sees exactly the same numbers: nothing depends on who asks.
- **Without a token**, the authenticated listener answers **401**. With a token that has neither `read` nor `hub:read` it answers **403**.
- The route is **also served on the read-only loopback listener**, with no token. It holds counts only, so a hub on the same machine can poll it without one. That listener answers only to the machine
  it runs on and serves no other signed-in data; this route is the one signed-in read it shares. A hub on another machine uses the authenticated listener with a token.

## 2. Issuing a hub token

At the workstation, as the operating-system user that runs the controller (token administration needs the `admin:tokens` scope, which that identity holds):

```bash
forgecommand token issue --principal example-hub --kind automation --preset hub-read --expires-in 90d --no-qr
```

The preset `hub-read` grants exactly the scope `hub:read` (`--scope hub:read` does the same). The answer is shown **once**; only the token's SHA-256 hash is stored:

```json
{
  "expires_at": "2027-01-19T10:00:00+00:00",
  "note": "This is the only time the token is shown; it is stored only as a SHA-256 hash.",
  "principal_id": "example-hub",
  "principal_kind": "automation",
  "scopes": [
    "hub:read"
  ],
  "token": "fct1.0123456789abcdef.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "token_id": "0123456789abcdef",
  "token_link": null
}
```

Give the token to the hub's configuration and keep it secret like any password. A token lasts from 60 seconds to 366 days. To end it early: `forgecommand token revoke 0123456789abcdef`
(the `token_id`), or see all of them with `forgecommand token list`. With `--kind human` the command refuses with *The hub:read scope is for an automation principal only* and issues nothing.

## 3. Asking

```bash
curl -s -H "Authorization: Bearer $TOKEN" "https://controller.example.test/api/v1/activity"
```

On the loopback listener of the controller's own machine (no token; use the address the listener was started with):

```bash
curl -s "http://127.0.0.1:8765/api/v1/activity"
```

The route takes **no options**: any query string is refused with 400. `GET` and `HEAD` are the only methods.

A full answer. The envelope is the one every read route uses (`schema_version`, `data`, `meta`); `data` is exactly the object described in the next sections, and nothing may be added to it
without a new schema version:

```json
{
  "schema_version": "1.0",
  "data": {
    "product": "forgecommand",
    "version": "1.0.0",
    "database_schema_version": 66,
    "rollout_mode": "SHADOW",
    "integrity": "ok",
    "switches": {"paused": false, "draining": false, "emergency_stop": false},
    "work": {"running": 2, "queued": 1, "needs_person": 1, "stopped": 2, "finished_last_24h": 2},
    "operator": {"HEALTHY": 9, "WAITING": 1, "DEGRADED": 1, "BLOCKED": 1, "NEEDS_OPERATOR_ACTION": 1, "FAILED": 1},
    "last_activity_at": "2026-10-21T09:58:12+00:00"
  },
  "meta": {
    "source": "controller_sqlite",
    "collected_at": "2026-10-21T10:00:00+00:00",
    "database_schema_version": 66,
    "audit_high_watermark": 4821,
    "limit": 50,
    "offset": 0,
    "has_more": false
  }
}
```

## 4. The answer, field by field

| Field | Type | Meaning |
| --- | --- | --- |
| `data.product` | string | Always `forgecommand`. |
| `data.version` | string | The controller's package version. |
| `data.database_schema_version` | integer | The controller database's schema version (this release: 66). |
| `data.rollout_mode` | string | The controller's rollout mode, for example `SHADOW` (the default: nothing leaves the controller). `UNKNOWN` when it cannot be read. |
| `data.integrity` | `ok`, `failed` or `unknown` | The database's quick check. It is cached for five minutes, so polling does not rescan the database. `unknown` when the check could not finish in time. |
| `data.switches.paused` | boolean | New work is paused. |
| `data.switches.draining` | boolean | Workers are draining: running work finishes, nothing new starts. |
| `data.switches.emergency_stop` | boolean | The emergency stop is on. |
| `data.work.*` | integers | Counts of tasks, defined in section 5. |
| `data.operator.*` | integers | The Status page's operator summary, section 5. |
| `data.last_activity_at` | string or `null` | The time of the newest audit record (the newest row by its key, so it needs no scan), or `null` when there is none. |
| `meta.*` | | The standard envelope's bookkeeping: where the data came from, when it was collected, the audit high-water mark (a running count of audit records) and the paging fields, which this route does not use (`limit` 50, `offset` 0, `has_more` false). |

## 5. What each count means

Every count comes from **a state set the Status page or the Agent Map already uses**; nothing here invents a new grouping. A *task* is one step of work the controller owns. The counts cover the
whole deployment, all projects together, and are taken in **one read transaction**, so they agree with one another.

| Count | Tasks in these states | Where the set comes from |
| --- | --- | --- |
| `work.running` | `LEASED`, `RUNNING`, `RESULT_PENDING`, `RECONCILE_PENDING`, `VERIFYING_CODE`, `VERIFYING_DOCS`, `CODE_VALID`, `DOC_IMPACT_CHECK`, `DOCUMENTING`, `READY_FOR_INTEGRATION`, `AUTOMATED_REVIEW`, `INTEGRATING` | The Agent Map's "in progress" states: a step a worker is executing or the controller is checking, documenting or integrating. |
| `work.queued` | `QUEUED`, `READY` | The Agent Map's waiting states. |
| `work.needs_person` | `HUMAN_APPROVAL_REQUIRED`, `PUBLICATION_REVIEW_REQUIRED` | The Agent Map's states that wait for a person's decision. |
| `work.stopped` | `STALLED`, `BLOCKED`, `BLOCKED_REMOTE_CONNECTIVITY`, `REWORK`, `POLICY_BLOCKED`, `FAILED`, `REMOTE_DIVERGENCE` | The stopped-work set the Agent Map and the stop/retry controls use. |
| `work.finished_last_24h` | `ACCEPTED`, `READY_FOR_MANUAL_PUBLICATION`, `FAILED`, `CANCELED`, **and** last changed within the last 24 hours | The ended states (the Agent Map's `completed` filter), limited to the last 24 hours by the task's last-change time. |

Notes:

- The first four are **current** counts, each task counted in at most one of them. `finished_last_24h` looks back: a task that failed an hour ago is in `stopped` (it is still in that state) **and** in
  `finished_last_24h` (it ended in the last day). A state in none of the sets (for example `CANCEL_REQUESTED`) is in no count.
- A step a person approved in SHADOW mode stays in its decision state (`needs_person`); the controller does not move it, because nothing leaves the controller in that mode.

`operator` is the **Status page's operator summary** (the same classification the Status page uses), counted across every unfinished task and the controller's health
items:

| Count | Means |
| --- | --- |
| `HEALTHY` | Nothing needs doing. |
| `WAITING` | Waiting for something that will happen by itself, such as a step that is queued. |
| `DEGRADED` | Still working, but a condition is worth a look (for example a credential that will expire soon). |
| `BLOCKED` | Cannot continue until a cause is resolved, one that often clears by itself (a full capacity pool, an unreachable machine). |
| `NEEDS_OPERATOR_ACTION` | Needs a person to act; it outranks `BLOCKED`. |
| `FAILED` | Ended in failure; the most severe state. |

Like the Status page, the summary classifies the newest 200 unfinished tasks plus every task that needs attention (up to a bound), so on a very large backlog the quiet `HEALTHY` and `WAITING`
counts can be lower than the number of tasks; the attention counts are not hidden by it.

## 6. Privacy

`data` has exactly the fields above, and every value is a number, a switch, a fixed word, a version, a time, or `null`. There is **no** task, request, project, account, person, device, token, machine,
endpoint or model name or identifier, no listener or network address, and no text from any worker. It is the same for an administrator, an operator, a service with `read` and a hub token.
Tests search the answer for every seeded name and identifier and find none.

A count alone can still tell a reader something (for example, that something is running). That is the point of a status feed. Do not give a hub token to a service you would not trust with that.

## 7. Bounds and errors

- **One read transaction**, bound by the controller's existing read deadline (an overrun is a 503, never a partial answer), reading only counts and the newest audit row by its key. The answer is a few hundred
  bytes, far under the 1 MiB bound every read has.
- **Polling.** The answer is cheap, but a hub should still poll gently (every few seconds at most); the integrity check is cached for five minutes in any case.
- Errors use the controller's standard body `{"schema_version": "1.0", "error": ..., "message": ...}`:

| Status | When | Body |
| --- | --- | --- |
| 200 | Success. | The answer above. |
| 400 | Any query string. | `{"schema_version": "1.0", "error": "invalid_request", "message": "The read-only dashboard request could not be completed."}` |
| 401 | No token, or a token that is wrong, expired or revoked (authenticated listener). | See the example below. |
| 403 | A token with neither `read` nor `hub:read`, or a hub token asking for any other route. | See the examples below. |
| 405 | A write method on the loopback listener. | A refusal; nothing is changed. |
| 503 | The database could not be read in time. | `{"schema_version": "1.0", "error": "unavailable", "message": "The read-only dashboard request could not be completed."}` |

```json
{"schema_version": "1.0", "error": "unauthenticated", "message": "A valid access token is required (Authorization: Bearer <token>). The token may be wrong, expired, or revoked."}
```

```json
{"schema_version": "1.0", "error": "forbidden", "message": "This credential is a hub token: it may read only the counts-only activity summary (GET /api/v1/activity) and /health, and nothing else. Ask an administrator for a token with the scope this needs."}
```

```json
{"schema_version": "1.0", "error": "forbidden", "message": "Your credentials do not include the 'read' scope."}
```

`GET /health` (also open to a hub token) is the controller's simple liveness answer.

## 8. Cross-origin use

The route sends **no cross-origin headers** (no `Access-Control-*`), and a browser's cross-origin preflight is not answered. This is deliberate. A hub should call it **from its own server**, or from a page
served from the same origin through a proxy. A web page that holds a token in the browser, and reads another origin directly, is the weaker design: the token would be visible to everything running in that page.
A hub's server-side fetch is not affected by cross-origin rules.

## 9. Versioning

The answer carries `"schema_version": "1.0"`, and `schemas/activity-v1.schema.json` (mirrored in the package) is its formal definition: `additionalProperties` is false at every level of `data`, so a
client can rely on the field set. A change that only **adds** a field to `data` would need a new schema version, announced in the release notes. A hub should read the fields it knows and ignore a different
`schema_version` it does not know, rather than guess.

See also: [Administer from the command line](guides/administer-from-the-cli.md) (the scope and the preset), [Agent Map API](agent-map-api.md) (the per-task graph this summary counts), [Security model](security-model/README.md).
