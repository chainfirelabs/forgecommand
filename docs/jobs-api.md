# Jobs API

This guide is for someone building an **automation client**: a service that asks ForgeCommand to do bounded work, follows it, and reads the result. It describes what a client sends, what it gets back,
and what it should do in each case. It is written against the implementation; the examples are real responses with identifiers shortened to readable placeholders. **The formal, normative contract
(version 1) is [Job contract v1](contracts/job-contract-v1.md)**: it states every rule with MUST and SHOULD, and where it differs from this guide the contract wins. It also describes the fixture server and the
contract test suite that let you build and test a client without a controller.

All examples use neutral names: the repository `example-project`, the automation principal `example-automation`, and a controller at `https://controller.example.test`. Replace them with your own.

Contents: [1 What a job is](#1-what-a-job-is) · [2 Before you start](#2-before-you-start) · [3 The flow](#3-the-flow) · [4 Authentication and the intent envelope](#4-authentication-and-the-intent-envelope) ·
[5 Uploading documents](#5-uploading-documents) · [6 Reads](#6-reads) · [7 Status reference](#7-status-reference) · [8 Result packet reference](#8-result-packet-reference) · [9 Errors](#9-errors) ·
[10 Idempotency, retries and recovery](#10-idempotency-retries-and-recovery) · [11 Limits and security notes](#11-limits-and-security-notes) · [12 Versioning](#12-versioning)

How-to sections for the parts added in the first erratum of version 1: [fetching and verifying a produced file](#fetching-and-verifying-a-file-the-job-produced), [reading who produced the work](#reading-who-produced-the-work),
and [running the fixture with persistence and faults](#running-the-fixture-with-persistence-and-faults). The part added by addendum 1 of version 1 is
[being told that a job finished (the completion callback)](#being-told-that-a-job-finished-the-completion-callback).

## 1. What a job is

A **job** is a piece of work, described in words, that an automation principal asks ForgeCommand to do in one registered repository (or one repository group). ForgeCommand records every job durably,
plans it, runs the plan's tasks on its workers, checks the results with its own checks, and reports a status and a result that it derives from its own records.

**Who decides what.**

- **A person decided the bounds, once.** A person with the approve level on the project confirmed a **plan template**: the repository, the highest risk, the paths the work may change, the checks every
  plan must run, the highest capability tier, the most tasks, and an expiry. The template is that person's standing approval. Your client cannot create or change one.
- **ForgeCommand checks both the template and the plan, every time.** When you submit, it judges the template (not revoked, not expired, your principal and risk inside it, the person who confirmed it still
  holding approve, an active token). When the plan is ready, it judges the template again and checks every step of the plan against the template's bounds. Only if both pass is the plan confirmed
  without a person. If anything fails, the plan waits for a person and the job reads `NEEDS_HUMAN`, with the reasons in plain words.
- **Changed work is still approved by people.** A job never approves changed work. A task that needs a person's approval makes the job `NEEDS_HUMAN`. A high-risk plan a person confirmed starts on the controller's next scheduling pass, and one a plan template confirmed is held until an
  administrator releases it. Nothing is ever pushed, merged, published or deployed by a job: publication stays a separate, manual step, and in SHADOW mode (the default) nothing leaves the controller.
- **Success means the controller's own records say so.** Process exit, worker words, and agent summaries are never acceptance evidence. A job is `SUCCEEDED` only when every one of its tasks is accepted in
  the controller's task records. Anything in doubt reads `UNKNOWN`, which is never success.

**What a job is not.** It is not a way to run a command, to reach another repository, to change settings, or to publish. `work.submit` (a person asking for work and confirming the plan) is a different
path and stays a person's: an automation principal is refused it even if it also holds the `work:submit` scope.

## 2. Before you start

You need two things, and a person (or the workstation operator) does both.

**1. A token for your automation principal.** At the workstation:

```bash
forgecommand token issue --principal example-automation --kind automation --scope read --scope job:submit --expires-in 30d
```

This prints the token once (only its hash is kept). `job:submit` lets the principal call `job.submit` and `job.cancel` and upload documents; `read` lets it read its jobs and download its documents. The scope
`job:submit` can be held by an automation principal only: a person's token is refused it. No other scope is needed.

**2. A plan template, confirmed by a person with approve on the project.** Look at it first with `--plan`; it prints what the principal may then submit, where, up to what risk, and a digest. Confirm exactly
that plan, or run the same command without `--plan` from a terminal and answer `y`:

```bash
forgecommand plan-template set --principal example-automation --repository example-project --risk-ceiling MEDIUM \
  --write-scope 'docs/**' --check 'python3 -m unittest discover -s tests' --max-tier standard --max-tasks 2 \
  --expires-at 2027-01-31 --description 'Keep the documentation in step' --plan
forgecommand plan-template list
forgecommand plan-template show TEMPLATE_ID
forgecommand plan-template revoke TEMPLATE_ID --reason 'No longer needed' --plan
```

An administrator can also list, set and revoke templates from the Admin page's "Plan templates" card; it sends the same two intents as these commands.

`list` and `show` print the template id (`pt-` and 16 hex characters) your client sends as `template_id`, and where the template stands (in force, revoked, replaced, expired, and so on). Revoking takes effect
at once. A template covers one repository (`--repository`) or one repository group (`--group`), never both.

**Where to send requests.** The controller's authenticated listener, over HTTPS behind your proxy or on the private network, for example `https://controller.example.test`. Send `Authorization: Bearer TOKEN` and
a `Host` header the listener allows. A client that is not a browser sends no `Origin` header: the controller's origin check accepts a request that has none (`_origin_check` in `service.py` returns at once when the header is absent) and refuses a cross-origin one; the `Host` header is checked separately (`_host_check`). Every route is under `/api/v1/`.

## 3. The flow

```
 client                               ForgeCommand                                   a person
   |                                       |                                              |
   |-- POST /api/v1/documents (optional) ->|  scan, store, owned by your principal        |
   |<-------------- document_id -----------|                                              |
   |                                       |                                              |
   |-- POST /api/v1/intents  job.submit -->|  judge the template; refuse = nothing created|
   |<------ job_id, request_id, status ----|  record the job, start planning              |
   |                                       |                                              |
   |-- GET /api/v1/external-jobs/{id} ---->|  PLANNING                                    |
   |                                       |  plan ready: judge template + plan again     |
   |                                       |     |                                        |
   |                                       |     +-- both pass --> confirmed by template  |
   |                                       |     |                    RUNNING  ...        |
   |                                       |     |                                        |
   |                                       |     +-- any fails --> NEEDS_HUMAN ---------->| confirm or discard
   |                                       |                                              |   the plan (their decision,
   |                                       |  tasks run, controller checks them           |   audited as theirs)
   |-- GET .../external-jobs/{id} -------->|  RUNNING / BLOCKED / NEEDS_HUMAN             |
   |-- GET .../external-jobs/{id}/result ->|  SUCCEEDED / FAILED / CANCELLED (final)      |
   |                                       |                                              |
   |-- POST /api/v1/intents  job.cancel -->|  keeps partial work                          |
```

**Polling.** There is no push in version 1; poll the status. A reasonable pattern: every 5 seconds for the first minute while the status is `QUEUED`, `PLANNING` or `RUNNING`, then every 15 to 30 seconds. Reads are
cheap and are not counted against the write limit. Stop when the result says `final: true`. Statuses that are not final but need something other than waiting:

- `NEEDS_HUMAN`: read `needs` and tell a person. A plan that waits for a person expires 30 minutes after it was made, and then the job reads `FAILED` ("expired"). Poll every minute or so, or alert.
- `BLOCKED`: a task cannot continue (blocked, stalled, or policy-blocked); the reason names it. It may clear by itself or may need an operator; poll slowly and alert if it lasts.
- `UNKNOWN`: the controller cannot say. Do not treat it as success or failure; read again shortly (see [section 10](#10-idempotency-retries-and-recovery)).

## 4. Authentication and the intent envelope

Writes are **intents**: one JSON object sent to `POST /api/v1/intents` with `Authorization: Bearer TOKEN` and `Content-Type: application/json`. The body of a network request is at most 16 KiB.

| Field | Required | Meaning |
|---|---|---|
| `schema_version` | yes | Always `"1.0"`. |
| `intent_type` | yes | `job.submit` or `job.cancel` for jobs. |
| `target` | yes | `"new"` for `job.submit`; the job id for `job.cancel`. 1 to 256 characters. |
| `params` | yes | An object; the fields are in the tables below. Any field not listed is refused. |
| `idempotency_key` | yes | 1 to 128 characters: letters, digits and `. _ : -`, starting with a letter or digit. See [section 10](#10-idempotency-retries-and-recovery). |
| `issued_at` | yes | ISO 8601 with a time zone (`Z` or an offset): the current UTC time when you build the envelope. Not more than 60 seconds in the future of the controller's clock. |
| `expires_at` | yes | After `issued_at`, and at most 10 minutes later. An intent that reaches the controller after this is refused as expired. |
| `precondition_digest` | no | Not needed for job intents (they are not human decisions). Leave it out. |

### `job.submit`

| Param | Required | Meaning |
|---|---|---|
| `template_id` | yes | The plan template, `pt-` and 16 hex characters. |
| `objective` | yes | What to do, in words: 1 to 4,000 characters. Refused if it looks like it holds a secret (a key, token or password); the value is not repeated in the answer. |
| `risk` | yes | `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. Must not be above the template's ceiling. |
| `correlation_id` | no | Your own reference, 1 to 128 characters of `A-Za-z0-9._:-`. Stored, echoed in every read, and never used to find duplicates. |
| `document_ids` | no | Up to 20 different document ids that your principal uploaded and has not attached. See [section 5](#5-uploading-documents). |
| `contract_version` | no | The contract version you speak, as text: `"1"` (the default). Anything else is refused with `invalid_intent`, before the rest of the request is looked at. See [section 12](#12-versioning). |
| `callback_url` | no | Addendum 1. An absolute `https` address (at most 2,048 bytes) that the controller sends a signed notice to when the job finishes or needs a person. Optional and never required: polling always works. Read `features` on the [contract read](#12-versioning) first; see [being told that a job finished](#being-told-that-a-job-finished-the-completion-callback). It is never returned by any read. |

The repository or group is the template's; it is never a parameter.

Request. **The times in every example of this guide are placeholders**: set `issued_at` to the current UTC time when you build the envelope and `expires_at` at most 10 minutes later (5 is a good value), or
the controller refuses it as expired (`410`):

```json
{
  "expires_at": "2026-10-20T09:05:00+00:00",
  "idempotency_key": "nightly-docs-2026-10-20",
  "intent_type": "job.submit",
  "issued_at": "2026-10-20T09:00:00+00:00",
  "params": {
    "correlation_id": "nightly-docs-2026-10-20",
    "objective": "Update the install guide so it names the new minimum version.",
    "risk": "LOW",
    "template_id": "pt-0123456789abcdef"
  },
  "schema_version": "1.0",
  "target": "new"
}
```

```bash
ISSUED=$(date -u +%Y-%m-%dT%H:%M:%SZ); EXPIRES=$(date -u -d '+5 minutes' +%Y-%m-%dT%H:%M:%SZ)     # GNU date; put them into envelope.json as issued_at and expires_at
curl -sS -X POST https://controller.example.test/api/v1/intents \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  --data @envelope.json
```

Answer (HTTP 200). `result.status` is the job's status at that moment; it is usually `PLANNING` or `RUNNING`:

```json
{
  "idempotent_replay": false,
  "intent_id": "intent-0123456789abcdef0123456789abcdef",
  "intent_type": "job.submit",
  "outcome": "SUCCEEDED",
  "result": {
    "job_id": "job-0123456789abcdef",
    "message": "The job was accepted. ForgeCommand is planning it; follow it with the job's status. The plan is confirmed without a person only if it stays inside the plan template; otherwise it waits for one.",
    "request_id": "rq-0123456789abcdef",
    "status": "RUNNING"
  },
  "schema_version": "1.0",
  "target": "new"
}
```

Nothing is created when the answer is a refusal (see [section 9](#9-errors)). When the answer is `SUCCEEDED`, the job exists: keep `result.job_id`.

### `job.cancel`

`target` is the job id. Only the job's own principal may cancel it.

| Param | Required | Meaning |
|---|---|---|
| `reason` | no | Why, in words: at most 500 characters. |
| `contract_version` | no | As for `job.submit`: `"1"` (the default) or refused with `invalid_intent`. |

- **Before the plan is confirmed**, the request is canceled and nothing is created.
- **After it is confirmed**, every task that has not ended is canceled with the controller's own task cancellation. Work already done and results already recorded are kept, and listed in the result's `preserved`.
- **Canceling twice** changes nothing and says so (`already_cancelled: true`).

```json
{
  "expires_at": "2026-10-20T09:05:00+00:00",
  "idempotency_key": "cancel-nightly-docs-2026-10-20",
  "intent_type": "job.cancel",
  "issued_at": "2026-10-20T09:00:00+00:00",
  "params": {
    "reason": "The nightly run was replaced."
  },
  "schema_version": "1.0",
  "target": "job-1123456789abcdef"
}
```

Answer (HTTP 200):

```json
{
  "idempotent_replay": false,
  "intent_id": "intent-1123456789abcdef0123456789abcdef",
  "intent_type": "job.cancel",
  "outcome": "SUCCEEDED",
  "result": {
    "already_cancelled": false,
    "cancelled_tasks": [
      "task-0123456789abcdef0123-step-1"
    ],
    "job_id": "job-1123456789abcdef",
    "message": "Cancel requested for 1 task(s); work already done is kept and listed in the job's result.",
    "not_cancelled_tasks": [],
    "stage": "after_confirm"
  },
  "schema_version": "1.0",
  "target": "job-1123456789abcdef"
}
```

A second cancel (HTTP 200):

```json
{
  "idempotent_replay": false,
  "intent_id": "intent-2123456789abcdef0123456789abcdef",
  "intent_type": "job.cancel",
  "outcome": "SUCCEEDED",
  "result": {
    "already_cancelled": true,
    "job_id": "job-1123456789abcdef",
    "message": "This job was already canceled, so nothing changed. Its status and what was kept are in the job's result."
  },
  "schema_version": "1.0",
  "target": "job-1123456789abcdef"
}
```

## 5. Uploading documents

A job can carry documents (text, Markdown, CSV, JSON, source code written as text, PDF, and PNG, JPEG, WebP or GIF pictures) that the planner reads with the objective. Upload first, then name the ids in `document_ids`.

**Who may upload.** `POST /api/v1/documents` accepts an automation principal that holds `job:submit` **and** has at least one plan template in force. Without either it gets 403. Every limit and check that
applies to a person applies to you: size, type, rate, concurrency, content-based type detection and the secret scan.

**The request.** The raw file is the body. Send `Content-Length` (chunked bodies are refused) and the file name in the header `X-ForgeCommand-Document-Name` (UTF-8, percent-encoded, at most 200 characters
decoded). `Content-Type` is only a hint; the controller decides what the file is from its content.

```bash
curl -sS -X POST https://controller.example.test/api/v1/documents \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: text/markdown" \
  -H "X-ForgeCommand-Document-Name: release-notes.md" --data-binary @release-notes.md
```

Answer (HTTP 200):

```json
{
  "digest": "a4e77a6e44382bfaf469f703b405ec38e266a3708a2844f15f20e0e14c3565c7",
  "document_id": "doc-0123456789abcdef",
  "media_type": "text/markdown",
  "name": "release-notes.md",
  "scan": {
    "findings": [],
    "needs_confirmation": false,
    "status": "clean",
    "summary": "No secrets were found by the controller's checks."
  },
  "size": 45
}
```

`scan.status` is `clean`, `findings` (lines and kinds, never the secret) or `not_scanned` (pictures, and a PDF whose text could not be read).

**Ownership and attaching.**

- The uploader owns the document. Only your principal can attach it, and only to its own job, once. A document that is not attached within 24 hours is deleted.
- `job.submit` attaches all of `document_ids` or none. An id that is someone else's, already attached, removed, or older than 24 hours is refused.
- **A document with secret-scan findings is refused for a job.** A person can choose "send anyway" for their own request; a job has no person to choose, so there is no such parameter and a finding fails closed.
  Remove the secret from the file, upload it again, and submit again.
- The plan records the digest of every attached document, so what the planner read is part of what was judged. The ids are recorded on the job (`document_ids`), the result lists each as an artifact with its
  digest, and the job's readers can download them with `GET /api/v1/documents/{document_id}`.

A file with findings:

```json
{
  "digest": "19e8729cbb170eb06e5767498f7f494dec3d48e3a02966ab009b59aef057ec0c",
  "document_id": "doc-1123456789abcdef",
  "media_type": "text/markdown",
  "name": "keys.md",
  "scan": {
    "findings": [
      {
        "line": 1,
        "rule": "aws-access-key"
      },
      {
        "line": 2,
        "rule": "secret-like value"
      }
    ],
    "needs_confirmation": true,
    "status": "findings",
    "summary": "2 possible secrets found (lines 1, 2): aws-access-key, secret-like value."
  },
  "size": 57
}
```

and the refusal when a job tries to carry it (HTTP 422):

```json
{
  "error": {
    "message": "The file 'keys.md' may contain secrets (2 possible secrets found (lines 1, 2): aws-access-key, secret-like value.), and a job cannot send a file with findings because no person is there to approve it. Nothing was started. Remove the secrets from the file, upload it again, and submit the job again.",
    "type": "JobRefused"
  },
  "idempotent_replay": false,
  "intent_id": "intent-3123456789abcdef0123456789abcdef",
  "intent_type": "job.submit",
  "outcome": "FAILED",
  "schema_version": "1.0",
  "target": "new"
}
```

An upload without the right (no `job:submit`, or no template in force), HTTP 403:

```json
{
  "error": "forbidden",
  "message": "Only a person who can ask for work, or an automation principal with the job:submit scope and a plan template in force, may attach documents. Your credentials do not allow it. Ask an administrator for access that can submit work, or a person with approve on the project to confirm a template for you.",
  "schema_version": "1.0"
}
```

A job with a clean document:

```json
{
  "idempotent_replay": false,
  "intent_id": "intent-4123456789abcdef0123456789abcdef",
  "intent_type": "job.submit",
  "outcome": "SUCCEEDED",
  "result": {
    "job_id": "job-2123456789abcdef",
    "message": "The job was accepted. ForgeCommand is planning it; follow it with the job's status. The plan is confirmed without a person only if it stays inside the plan template; otherwise it waits for one.",
    "request_id": "rq-1123456789abcdef",
    "status": "RUNNING"
  },
  "schema_version": "1.0",
  "target": "new"
}
```

## 6. Reads

Four routes, all `GET`, all needing the `read` scope. The first three accept one optional query option, `?contract_version=1` (see [section 12](#12-versioning)); any other option is refused with `400 invalid_request`. The fourth, the file fetch, also takes `commit` and `path`:

| Route | Returns |
|---|---|
| `GET /api/v1/external-jobs/contract` | The contract versions the controller supports: `{"schema_version": "1.0", "supported_contract_versions": ["1"], "current": "1"}`. No job data. |
| `GET /api/v1/external-jobs/{job_id}` | The job and its status (validates against `schemas/job-status-v1.schema.json`). |
| `GET /api/v1/external-jobs/{job_id}/result` | The result packet (validates against `schemas/job-result-v1.schema.json`). |
| `GET /api/v1/external-jobs/{job_id}/files` | The bytes of one file the job produced, read from git and verified by SHA-256 (see [Fetching and verifying a file the job produced](#fetching-and-verifying-a-file-the-job-produced)). |

`job_id` is `job-` and 16 hex characters; anything else is not a job route. There is no list route in version 1: keep the ids your client submitted. (`GET /api/v1/jobs` is a different resource, the operator's
integration and documentation list, and is for administrators only. `GET /api/v1/jobs/{job_id}` is **not** a job read.)

**Who may read.** The job's own principal; a person who may read every repository the job's target covers; an administrator; the workstation. Anyone else, including another automation principal, gets `404
not_found`, the same answer as for a job that does not exist.

### The job

| Field | Meaning |
|---|---|
| `schema_version`, `contract_version` | `"1.0"` and `"1"` (see [section 12](#12-versioning)). |
| `job.job_id`, `job.request_id`, `job.plan_id` | The job, the controller's request for it, and the plan (`null` until planning has started). |
| `job.correlation_id` | Your reference, or `null`. |
| `job.template_id`, `job.template_version` | The template version the job was admitted under. |
| `job.target` | `{"kind": "repository" or "group", "id": ...}`. |
| `job.risk` | The risk the job asked for. |
| `job.status` | One of the statuses in [section 7](#7-status-reference). |
| `job.reason` | One sentence in plain words about the status, or `null`. |
| `job.needs` | When `NEEDS_HUMAN` because the plan did not pass: the refusal sentences (at most 8), otherwise `[]`. |
| `job.tasks` | At most 64 `{task_id, state, words}` from the controller's task records. `state` is the controller's task state; `words` is the plain-words version. |
| `job.document_ids` | The documents attached. |
| `job.created_at`, `job.updated_at` | UTC timestamps; `updated_at` is the newest of the job's records. |
| `job.callback` | Addendum 1. `null` unless the submission carried a `callback_url`; otherwise `{"transport": "https" or "http", "events": [...]}` with the delivery state of each notice (never the address). See [being told that a job finished](#being-told-that-a-job-finished-the-completion-callback). |
| `job.started_at`, `job.completed_at` | When the first attempt of the job's tasks started, and when the job became final; each is `null` until it is true (the job is not final, or no attempt has started). Both are the controller's records, see [Reading who produced the work](#reading-who-produced-the-work). |

Planning (HTTP 200):

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "ref-1",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-3123456789abcdef",
    "needs": [],
    "plan_id": "wp-0123456789abcdef",
    "reason": "The controller is preparing a plan for the job.",
    "request_id": "rq-2123456789abcdef",
    "risk": "LOW",
    "status": "PLANNING",
    "target": {
      "id": "example-project",
      "kind": "repository"
    },
    "tasks": [],
    "template_id": "pt-0123456789abcdef",
    "template_version": 1,
    "updated_at": "2026-10-20T09:00:00+00:00"
  },
  "schema_version": "1.0"
}
```

Running (the tasks exist and are waiting for or using a worker):

```json
{
  "contract_version": "1",
  "job": {
    "completed_at": null,
    "correlation_id": "nightly-docs-2026-10-20",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-0123456789abcdef",
    "needs": [],
    "plan_id": "wp-1123456789abcdef",
    "reason": null,
    "request_id": "rq-0123456789abcdef",
    "risk": "LOW",
    "started_at": null,
    "status": "RUNNING",
    "target": {
      "id": "example-project",
      "kind": "repository"
    },
    "tasks": [
      {
        "state": "READY",
        "task_id": "task-1123456789abcdef0123-step-0",
        "words": "Ready: waiting for a worker"
      }
    ],
    "template_id": "pt-0123456789abcdef",
    "template_version": 1,
    "updated_at": "2026-10-20T09:00:00+00:00"
  },
  "schema_version": "1.0"
}
```

Waiting for a person: the plan wrote outside the template, so it was not confirmed and nothing was started. `needs` says why and what to do:

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "ref-1",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-4123456789abcdef",
    "needs": [
      "The task step-0 would change 'src/**', which is outside what template pt-0123456789abcdef allows ('docs/**'). Nothing was started. Ask for work inside those paths, or ask a person with approve on example-project to confirm a template that allows it."
    ],
    "plan_id": "wp-2123456789abcdef",
    "reason": "The plan did not pass the plan template, so it waits for a person with approve on the project to confirm or discard it.",
    "request_id": "rq-3123456789abcdef",
    "risk": "LOW",
    "status": "NEEDS_HUMAN",
    "target": {
      "id": "example-project",
      "kind": "repository"
    },
    "tasks": [],
    "template_id": "pt-0123456789abcdef",
    "template_version": 1,
    "updated_at": "2026-10-20T09:00:00+00:00"
  },
  "schema_version": "1.0"
}
```

Succeeded:

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "nightly-docs-2026-10-20",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-0123456789abcdef",
    "needs": [],
    "plan_id": "wp-1123456789abcdef",
    "reason": "All 1 task(s) were accepted by the controller.",
    "request_id": "rq-0123456789abcdef",
    "risk": "LOW",
    "status": "SUCCEEDED",
    "target": {
      "id": "example-project",
      "kind": "repository"
    },
    "tasks": [
      {
        "state": "ACCEPTED",
        "task_id": "task-1123456789abcdef0123-step-0",
        "words": "Done: accepted"
      }
    ],
    "template_id": "pt-0123456789abcdef",
    "template_version": 1,
    "updated_at": "2026-10-20T09:00:00+00:00"
  },
  "schema_version": "1.0"
}
```

Canceled (one task finished and was kept, the other was stopped):

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "ref-1",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-1123456789abcdef",
    "needs": [],
    "plan_id": "wp-3123456789abcdef",
    "reason": "1 of 2 task(s) were canceled; the work of the others is kept.",
    "request_id": "rq-4123456789abcdef",
    "risk": "LOW",
    "status": "CANCELLED",
    "target": {
      "id": "example-project",
      "kind": "repository"
    },
    "tasks": [
      {
        "state": "ACCEPTED",
        "task_id": "task-0123456789abcdef0123-step-0",
        "words": "Done: accepted"
      },
      {
        "state": "CANCELED",
        "task_id": "task-0123456789abcdef0123-step-1",
        "words": "Canceled"
      }
    ],
    "template_id": "pt-0123456789abcdef",
    "template_version": 1,
    "updated_at": "2026-10-20T09:00:03+00:00"
  },
  "schema_version": "1.0"
}
```

Blocked (a task stopped making progress):

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "ref-1",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-5123456789abcdef",
    "needs": [],
    "plan_id": "wp-4123456789abcdef",
    "reason": "Stopped making progress",
    "request_id": "rq-5123456789abcdef",
    "risk": "LOW",
    "status": "BLOCKED",
    "target": {
      "id": "example-project",
      "kind": "repository"
    },
    "tasks": [
      {
        "state": "STALLED",
        "task_id": "task-2123456789abcdef0123-step-0",
        "words": "Stopped making progress"
      }
    ],
    "template_id": "pt-0123456789abcdef",
    "template_version": 1,
    "updated_at": "2026-10-20T09:00:03+00:00"
  },
  "schema_version": "1.0"
}
```

Failed (a task failed the controller's checks):

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "ref-1",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-6123456789abcdef",
    "needs": [],
    "plan_id": "wp-5123456789abcdef",
    "reason": "1 of 1 task(s) failed the controller's checks.",
    "request_id": "rq-6123456789abcdef",
    "risk": "LOW",
    "status": "FAILED",
    "target": {
      "id": "example-project",
      "kind": "repository"
    },
    "tasks": [
      {
        "state": "FAILED",
        "task_id": "task-3123456789abcdef0123-step-0",
        "words": "Failed a controller check"
      }
    ],
    "template_id": "pt-0123456789abcdef",
    "template_version": 1,
    "updated_at": "2026-10-20T09:00:00+00:00"
  },
  "schema_version": "1.0"
}
```

Unknown (a task is reconnecting to its machine; the controller will not guess):

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "ref-1",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-7123456789abcdef",
    "needs": [],
    "plan_id": "wp-6123456789abcdef",
    "reason": "A task is in a state that is not settled (RECONCILE_PENDING), so the job is not reported as anything else. The controller keeps trying to reconcile it; check again shortly.",
    "request_id": "rq-7123456789abcdef",
    "risk": "LOW",
    "status": "UNKNOWN",
    "target": {
      "id": "example-project",
      "kind": "repository"
    },
    "tasks": [
      {
        "state": "RECONCILE_PENDING",
        "task_id": "task-4123456789abcdef0123-step-0",
        "words": "Reconnecting to the machine"
      }
    ],
    "template_id": "pt-0123456789abcdef",
    "template_version": 1,
    "updated_at": "2026-10-20T09:00:00+00:00"
  },
  "schema_version": "1.0"
}
```

A job that is not yours, or does not exist (HTTP 404):

```json
{
  "error": "not_found",
  "message": "That job is not known to you. Check the job id.",
  "schema_version": "1.0"
}
```

### Fetching and verifying a file the job produced

The result lists every file a job produced as an artifact of kind `file`: its path, the commit it is read from, its size, the SHA-256 of its exact bytes, and a `fetch` link. A job that added `docs/new-guide.md`
and deleted `docs/old.md` reads like this (the parts that matter are the `ADDED` and `DELETED` changes and the `file` artifact):

```json
{
  "artifacts": [
    {
      "kind": "commit",
      "ref": "0123456789abcdef0123456789abcdef01234567",
      "sha256": null
    },
    {
      "commit": "0123456789abcdef0123456789abcdef01234567",
      "fetch": "/api/v1/external-jobs/job-0123456789abcdef/files?commit=0123456789abcdef0123456789abcdef01234567&path=docs/new-guide.md",
      "kind": "file",
      "ref": "docs/new-guide.md",
      "sha256": "30de34d7d4736a7d267bbfa20dd78259f47e13a1e03ce08d6227bd923bbef0d2",
      "size": 34,
      "task_id": "task-0123456789abcdef-step-0",
      "type": "file"
    }
  ],
  "checks": [
    {
      "name": "python3 -m unittest discover -s tests",
      "outcome": "PASSED"
    }
  ],
  "completed_at": "2026-10-20T09:12:45+00:00",
  "contract_version": "1",
  "correlation_id": "nightly-docs-2026-10-20",
  "decisions": [],
  "files_changed": [
    {
      "change": "ADDED",
      "path": "docs/new-guide.md"
    },
    {
      "change": "DELETED",
      "path": "docs/old.md"
    }
  ],
  "files_truncated": false,
  "final": true,
  "job_id": "job-0123456789abcdef",
  "preserved": null,
  "producers": [
    {
      "attempt_id": null,
      "attempt_number": null,
      "completed_at": null,
      "machine_id": null,
      "model_identity": "example-model-1",
      "outcome": "READY",
      "provider": null,
      "role": "planning",
      "runtime_kind": null,
      "runtime_version": null,
      "started_at": null,
      "task_id": null,
      "worker_id": null
    },
    {
      "attempt_id": "attempt-0123456789ab",
      "attempt_number": 1,
      "completed_at": "2026-10-20T09:09:30+00:00",
      "machine_id": "example-machine",
      "model_identity": "example-model-1",
      "outcome": "VERIFIED",
      "provider": null,
      "role": "implementation",
      "runtime_kind": "example-runtime",
      "runtime_version": "1.0.0",
      "started_at": "2026-10-20T09:01:10+00:00",
      "task_id": "task-0123456789abcdef-step-0",
      "worker_id": "worker-attempt-0123456789ab"
    },
    {
      "attempt_id": "attempt-0123456789ab",
      "attempt_number": null,
      "completed_at": "2026-10-20T09:11:00+00:00",
      "machine_id": null,
      "model_identity": null,
      "outcome": "ESCALATE",
      "provider": null,
      "role": "review",
      "runtime_kind": "example-runtime",
      "runtime_version": null,
      "started_at": null,
      "task_id": "task-0123456789abcdef-step-0",
      "worker_id": null
    }
  ],
  "risks": [],
  "schema_version": "1.0",
  "started_at": "2026-10-20T09:01:10+00:00",
  "status": "SUCCEEDED",
  "summary": "All 1 task(s) were accepted by the controller. 2 file(s) changed; the controller's checks: 1 of 1 passed."
}
```

What each part means for you:

- **`files_changed[].change`** says what happened to each path: `ADDED`, `MODIFIED`, `DELETED` or `RENAMED` (the controller asks git; a renamed file is `RENAMED` at its new path and its old path is `DELETED`). When the
  controller could not work it out the value is `CHANGED`: changed, kind not known. It is still correct.
- **A deleted file has no `file` artifact**, because it has no bytes. A path that is in `files_changed` and has no artifact is not proof that nothing happened to it: `files_changed` is the record of what changed.
- **`artifacts[]` with `kind: "file"`** has `ref` (the path), `commit` (the commit of the job's task that holds the file; it never moves), `task_id`, `size`, `sha256` and `fetch`. **The `sha256` is the digest of the exact bytes
  the `fetch` link returns.** The commit artifact keeps `sha256: null`: a commit is identified by its id, and the bytes you check are the files'.
- **A symbolic link or a submodule** is listed with `type: "symlink"` or `"submodule"`, no `sha256` and **no `fetch` link**: you can see that the entry exists, and you are not given its content.
- **A file over 10 MiB (10,485,760 bytes)** is listed with its `size` and `sha256` and a `fetch` link, but the fetch refuses it with `413 too_large`; read it from the repository, and check your copy against the `sha256`.
- **A file over 256 MiB** is too large for the controller to hash. It is listed with its `size`, `sha256: null` and **no `fetch` link**; if you ask for that pair by hand the answer is still `413 too_large` (not `404`), with a message that says it is too large to hash.
- **The list can change until the job is final.** File artifacts come from each task's **latest verified attempt**. They can appear before the job is final, and they can change until the result says `final: true` (a later attempt replaces an earlier one, and the earlier attempt's commit is no longer served). If you record produced artifacts, **fetch them only from a final result**.

**To fetch a file**, send `GET` to the controller's own address plus the `fetch` link, with the same bearer token (the job's principal needs only the `read` scope). The answer is `200` with the file as the body
(`application/octet-stream`), and the headers `Content-Length`, `Cache-Control: no-store` and `X-Content-SHA256` (the digest of the body):

```text
GET /api/v1/external-jobs/job-0123456789abcdef/files?commit=0123456789abcdef0123456789abcdef01234567&path=docs/new-guide.md
Authorization: Bearer TOKEN

HTTP/1.1 200 OK
Content-Type: application/octet-stream
Content-Length: 34
X-Content-SHA256: 30de34d7d4736a7d267bbfa20dd78259f47e13a1e03ce08d6227bd923bbef0d2
Cache-Control: no-store
```

**Always verify.** Compare the SHA-256 of the bytes you received with the artifact's `sha256` (and with the header) before you use the file, and throw the bytes away if they differ. A complete example, standard library only:

```python
import hashlib
import json
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://controller.example.test"
TOKEN = "TOKEN"          # a token with the read scope; keep it secret
JOB = "job-0123456789abcdef"


def get(path_and_query: str) -> tuple[int, dict, bytes]:
    request = urllib.request.Request(BASE + path_and_query, headers={"Authorization": "Bearer " + TOKEN})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as refused:      # a refusal is a JSON body: {"schema_version", "error", "message"}
        return refused.code, dict(refused.headers), refused.read()


status, _headers, body = get(f"/api/v1/external-jobs/{JOB}/result")
result = json.loads(body)
produced = {}
for artifact in result["artifacts"]:
    if artifact["kind"] != "file":
        continue
    if "fetch" not in artifact:        # a link, a submodule, or a file too large to hash: nothing to fetch
        print("not fetched:", artifact["ref"], artifact["type"])
        continue
    status, headers, data = get(artifact["fetch"])       # the link is relative; it already holds the commit and the percent-encoded path
    if status == 413:                  # over 10 MiB: read it from the repository instead
        print("too large to fetch:", artifact["ref"], artifact["size"], "bytes; expect", artifact["sha256"])
        continue
    if status != 200:
        raise SystemExit(f"{artifact['ref']}: {status} {json.loads(data)['message']}")
    digest = hashlib.sha256(data).hexdigest()
    if digest != artifact["sha256"] or digest != headers.get("X-Content-SHA256"):
        raise SystemExit(f"{artifact['ref']}: the bytes do not match the digest in the result, so they were discarded")
    produced[artifact["ref"]] = data       # verified: now it is yours to use (still untrusted content: never run it just because it was served)
print(sorted(produced))
```

The same check from a shell:

```bash
BASE=https://controller.example.test
TOKEN=...                                      # a token with the read scope
JOB=job-0123456789abcdef
FETCH_LINK=$(curl -sS "$BASE/api/v1/external-jobs/$JOB/result" -H "Authorization: Bearer $TOKEN" \
  | python3 -c 'import json,sys; print(next(a["fetch"] for a in json.load(sys.stdin)["artifacts"] if a["kind"] == "file" and a["ref"] == "docs/new-guide.md"))')   # the artifact'"'"'s own fetch field
curl -sS -D headers.txt -o new-guide.md "$BASE$FETCH_LINK" -H "Authorization: Bearer $TOKEN"
echo "30de34d7d4736a7d267bbfa20dd78259f47e13a1e03ce08d6227bd923bbef0d2  new-guide.md" | sha256sum --check     # the digest comes from the result, not from the response
```

**What the route will not do.** It serves only a `commit` and `path` pair that the job's own result lists. Another commit, another path, a deleted file, a link, a submodule, a path with `..`, an absolute path, and a job
that is not yours are all the same `404 not_found`, which does not say whether the path exists. A request without `commit` or `path` is `400 invalid_request`. The bytes are read from git, never from a working
tree, so what you fetch is what was committed. The fetch is a read: it creates nothing, changes nothing and may be repeated.

## 7. Status reference

The status is derived on every read from the request, the plan, the task rows and their verification records. It is never stored and never taken from an agent.

| Status | Meaning | Final | What the client should do |
|---|---|---|---|
| `QUEUED` | Recorded, waiting to be planned. | no | Poll. |
| `PLANNING` | A plan is being prepared, or is ready and being checked against the template. | no | Poll. |
| `NEEDS_HUMAN` | The plan did not pass the template (see `needs`), or changed work needs a person's approval, or a plan template confirmed a high-risk plan and its tasks are held until an administrator releases it (Agent Map "Release plan", or `forgecommand plan release-hold PLAN_ID`), or a person approved a change but nothing is merged or published (SHADOW mode). | no | Tell a person; poll slowly. A person with approve confirms or discards the plan or decides the review. |
| `RUNNING` | The plan was confirmed and its tasks are queued, running or being checked. | no | Poll. |
| `SUCCEEDED` | Every task is accepted in the controller's records (`ACCEPTED` or `READY_FOR_MANUAL_PUBLICATION`). | yes | Read the result. Publication, if any, is a separate manual step. |
| `FAILED` | Planning failed or the plan expired before anyone confirmed it, or tasks failed the controller's checks. `reason` says which. | yes | Read the reason. Submit a new job (with a new idempotency key) if you still want it done. |
| `CANCELLED` | The job was canceled (by your principal, or a person discarded its plan or canceled its tasks). Work already done is kept. | yes, once no task is still stopping | Read `preserved` in the result. |
| `BLOCKED` | A task is blocked, stalled or policy-blocked. `reason` says which. | no | Poll slowly; alert a person if it lasts. |
| `UNKNOWN` | The controller cannot say: a task is reconciling or diverged, a state is not one it maps, or a record could not be read. **Never success.** | no | Read again shortly; do not resubmit. |

`final` in the result is true only for `SUCCEEDED`, `FAILED` and `CANCELLED`.

## 8. Result packet reference

`GET /api/v1/external-jobs/{job_id}/result` returns one object that validates against `schemas/job-result-v1.schema.json` (also shipped inside the package). It is available at every stage: **before the
job is final it is partial** (`final: false`) and holds whatever the controller knows so far. It is built only from the controller's records (the request, the plan, the task and attempt rows, the
verification records and the job's events), never from what a worker or agent claimed.

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | `"1.0"` | The shape of the packet. |
| `contract_version` | `"1"` | The version of this contract (see [section 12](#12-versioning)). |
| `job_id` | string | `job-` and 16 hex characters. |
| `correlation_id` | string or `null` | Your reference. |
| `status` | string | The same status as the job read. |
| `final` | boolean | True only for `SUCCEEDED`, `FAILED` and `CANCELLED`, and (for `CANCELLED`) only once no task is still stopping. `false` means the packet is partial. |
| `summary` | string, at most 2,000 characters | The reason, the sentences in `needs` if any, the number of changed files and how many of the controller's checks passed. |
| `files_changed` | array of `{path, change}`, at most 500 | The paths in the controller's verification records of each task's latest verified candidate. `change` is `ADDED`, `MODIFIED`, `DELETED` or `RENAMED` when the controller could compute it from git, and `CHANGED` ("changed, kind not known") when it could not. |
| `files_truncated` | boolean | True if more than 500 paths were changed and the list is cut short. |
| `checks` | array of `{name, outcome}`, at most 200 | The controller's own checks from its verification records, `PASSED` or `FAILED`; for a task that has no verified candidate yet, one entry `The controller's checks for task ...` that is `NOT_RUN` (the task has not reached verification) or `UNKNOWN`. Never a worker's claim. |
| `decisions` | array of `{kind, by, at, words}`, at most 50 | `CONFIRMED_BY_TEMPLATE` (the controller), `HELD_FOR_PERSON` (the controller, with the sentences), `PERSON_APPROVED` (a person approved a change), `CANCEL_REQUESTED` (your principal). |
| `risks` | array of strings, at most 50 | The plan's notes and any task that is blocked, stalled, policy-blocked or failed. |
| `artifacts` | array of objects, at most 600 | Each has `kind`, `ref` and `sha256`. `commit` (`ref` is the git commit id; `sha256` is `null`), `document` (`ref` is the document id; `sha256` is the digest the controller recorded when the file was uploaded) and `file` (a file the job produced, with `commit`, `task_id`, `size`, `type` and a `fetch` link; see [Fetching and verifying a file the job produced](#fetching-and-verifying-a-file-the-job-produced)). `log` is reserved. **A digest is never invented**: it is `null` unless the controller holds a digest record. |
| `started_at`, `completed_at` | string or `null` | When the work started and when the job became final, the same values as in the job read. |
| `producers` | array of objects, at most 200 | Who produced the work and when: the planner, every attempt, every review, as the controller recorded them. See [Reading who produced the work](#reading-who-produced-the-work). |
| `preserved` | object or `null` | After a cancel: `{tasks, attempts, commits}`, what was kept. `null` for a job that was not canceled. |

Succeeded, with a verified candidate (HTTP 200):

```json
{
  "artifacts": [
    {
      "kind": "commit",
      "ref": "9f2b7c41d8e05a63b1c4f7a29d0e6b83a5c14f70",
      "sha256": null
    }
  ],
  "checks": [
    {
      "name": "python3 -m unittest discover -s tests",
      "outcome": "PASSED"
    }
  ],
  "contract_version": "1",
  "correlation_id": "nightly-docs-2026-10-20",
  "decisions": [
    {
      "at": "2026-10-20T09:00:00+00:00",
      "by": "controller",
      "kind": "CONFIRMED_BY_TEMPLATE",
      "words": "The plan stayed inside plan template pt-0123456789abcdef (version 1), so it was confirmed without a person."
    }
  ],
  "files_changed": [
    {
      "change": "CHANGED",
      "path": "docs/guide.md"
    },
    {
      "change": "CHANGED",
      "path": "docs/install.md"
    }
  ],
  "files_truncated": false,
  "final": true,
  "job_id": "job-0123456789abcdef",
  "preserved": null,
  "risks": [],
  "schema_version": "1.0",
  "status": "SUCCEEDED",
  "summary": "All 1 task(s) were accepted by the controller. 2 file(s) changed; the controller's checks: 1 of 1 passed."
}
```

Waiting for a person (partial; `final` is false, and the decision records why):

```json
{
  "artifacts": [],
  "checks": [],
  "contract_version": "1",
  "correlation_id": "ref-1",
  "decisions": [
    {
      "at": "2026-10-20T09:00:00+00:00",
      "by": "controller",
      "kind": "HELD_FOR_PERSON",
      "words": "The task step-0 would change 'src/**', which is outside what template pt-0123456789abcdef allows ('docs/**'). Nothing was started. Ask for work inside those paths, or ask a person with approve on example-project to confirm a template that allows it."
    }
  ],
  "files_changed": [],
  "files_truncated": false,
  "final": false,
  "job_id": "job-4123456789abcdef",
  "preserved": null,
  "risks": [],
  "schema_version": "1.0",
  "status": "NEEDS_HUMAN",
  "summary": "The plan did not pass the plan template, so it waits for a person with approve on the project to confirm or discard it. The task step-0 would change 'src/**', which is outside what template pt-0123456789abcdef allows ('docs/**'). Nothing was started. Ask for work inside those paths, or ask a person with approve on example-project to confirm a template that allows it. 0 file(s) changed; the controller's checks: 0 of 0 passed."
}
```

Canceled with preserved work:

```json
{
  "artifacts": [
    {
      "kind": "commit",
      "ref": "4a81e6c3f09b52d7e8a1c60f3b95d247e1a8c6f3",
      "sha256": null
    }
  ],
  "checks": [
    {
      "name": "python3 -m unittest discover -s tests",
      "outcome": "PASSED"
    },
    {
      "name": "The controller's checks for task task-0123456789abcdef0123-step-1",
      "outcome": "NOT_RUN"
    }
  ],
  "contract_version": "1",
  "correlation_id": "ref-1",
  "decisions": [
    {
      "at": "2026-10-20T09:00:00+00:00",
      "by": "controller",
      "kind": "CONFIRMED_BY_TEMPLATE",
      "words": "The plan stayed inside plan template pt-0123456789abcdef (version 1), so it was confirmed without a person."
    },
    {
      "at": "2026-10-20T09:00:03+00:00",
      "by": "example-automation",
      "kind": "CANCEL_REQUESTED",
      "words": "The job's automation principal canceled the job."
    }
  ],
  "files_changed": [
    {
      "change": "CHANGED",
      "path": "docs/guide.md"
    },
    {
      "change": "CHANGED",
      "path": "docs/install.md"
    }
  ],
  "files_truncated": false,
  "final": true,
  "job_id": "job-1123456789abcdef",
  "preserved": {
    "attempts": [
      "attempt-0123456789abcdef0123"
    ],
    "commits": [
      "4a81e6c3f09b52d7e8a1c60f3b95d247e1a8c6f3"
    ],
    "tasks": [
      "task-0123456789abcdef0123-step-0",
      "task-0123456789abcdef0123-step-1"
    ]
  },
  "risks": [],
  "schema_version": "1.0",
  "status": "CANCELLED",
  "summary": "1 of 2 task(s) were canceled; the work of the others is kept. 2 file(s) changed; the controller's checks: 1 of 2 passed."
}
```

Unknown (partial):

```json
{
  "artifacts": [],
  "checks": [
    {
      "name": "The controller's checks for task task-4123456789abcdef0123-step-0",
      "outcome": "UNKNOWN"
    }
  ],
  "contract_version": "1",
  "correlation_id": "ref-1",
  "decisions": [
    {
      "at": "2026-10-20T09:00:00+00:00",
      "by": "controller",
      "kind": "CONFIRMED_BY_TEMPLATE",
      "words": "The plan stayed inside plan template pt-0123456789abcdef (version 1), so it was confirmed without a person."
    }
  ],
  "files_changed": [],
  "files_truncated": false,
  "final": false,
  "job_id": "job-7123456789abcdef",
  "preserved": null,
  "risks": [],
  "schema_version": "1.0",
  "status": "UNKNOWN",
  "summary": "A task is in a state that is not settled (RECONCILE_PENDING), so the job is not reported as anything else. The controller keeps trying to reconcile it; check again shortly. 0 file(s) changed; the controller's checks: 0 of 1 passed."
}
```

A job with an attached document (partial, still running):

```json
{
  "artifacts": [
    {
      "kind": "document",
      "ref": "doc-0123456789abcdef",
      "sha256": "a4e77a6e44382bfaf469f703b405ec38e266a3708a2844f15f20e0e14c3565c7"
    }
  ],
  "checks": [
    {
      "name": "The controller's checks for task task-5123456789abcdef0123-step-0",
      "outcome": "NOT_RUN"
    }
  ],
  "contract_version": "1",
  "correlation_id": null,
  "decisions": [
    {
      "at": "2026-10-20T09:00:00+00:00",
      "by": "controller",
      "kind": "CONFIRMED_BY_TEMPLATE",
      "words": "The plan stayed inside plan template pt-0123456789abcdef (version 1), so it was confirmed without a person."
    }
  ],
  "files_changed": [],
  "files_truncated": false,
  "final": false,
  "job_id": "job-2123456789abcdef",
  "preserved": null,
  "risks": [],
  "schema_version": "1.0",
  "status": "RUNNING",
  "summary": "The job is being worked on. 0 file(s) changed; the controller's checks: 0 of 1 passed."
}
```

### Reading who produced the work

`producers` has one entry for each attempt of each of the job's tasks, one for the planner and one for each review decision. Every entry has the same fields, and a value that was not recorded is `null`:

| Field | Meaning |
|---|---|
| `task_id`, `attempt_id`, `attempt_number` | The task and attempt (`null` for the planner). |
| `role` | `implementation`, `documentation`, `review` or `planning`. |
| `worker_id`, `runtime_kind`, `machine_id` | The controller's id of the worker, the kind of runtime it ran on, and the machine, when known. |
| `model_identity`, `provider`, `runtime_version` | The identity the runtime reported and the controller recorded, a reviewer's provider, and the runtime's version when a record has it. |
| `started_at`, `completed_at` | The attempt record's own times. |
| `outcome` | The attempt's status as recorded, or a reviewer's decision. |

In the example above the planner and the attempt report `example-model-1`, and the review used no model, so its `model_identity` is `null`.

**These fields are evidence, not proof.** They are the controller's records of what it dispatched and what the runtime reported. `model_identity` is what the runtime or adapter said it was, at registration or at the time of the
attempt, and the controller recorded; the controller never infers it. If you need the identity for your own records (for example, to note which model drafted a recommendation), **copy it from `producers`, and treat `null` as "not
recorded"**: do not fill in a value yourself, and do not treat the identity as a guarantee.

```python
for entry in result["producers"]:
    if entry["role"] == "implementation":
        model = entry["model_identity"] or "not recorded"
        print(entry["attempt_number"], entry["runtime_kind"], model, entry["started_at"], entry["completed_at"], entry["outcome"])
```

`job.started_at` is the start of the first attempt and `job.completed_at` is set once the job is final (and no task is still stopping); both are in the job read and in the result, so the result alone says when the work happened.

## 9. Errors

Two shapes. A request the controller refuses before running it gets an HTTP error and a body of `{schema_version, error, message}`. A request that was accepted and then refused or failed while running gets
HTTP 422 and the intent answer with `outcome: "FAILED"` and `error: {type, message}`; nothing was created. Every message says what failed, why it matters and what to do next, in plain words.

| HTTP | `error` | When |
|---|---|---|
| 200 | | `outcome: "SUCCEEDED"` (also an idempotent replay, with `idempotent_replay: true`). |
| 400 | `invalid_intent` | The envelope or a param is not valid (unknown field, a wrong value, an unsupported `contract_version`, an `issued_at` in the future, an objective that looks like a secret). Nothing was done. |
| 400 | `invalid_request` | A read with an option other than `contract_version`, an option given twice, or a body on a GET. |
| 400 | `unsupported_contract_version` | A read named a `contract_version` the controller does not support. Read the contract (`GET /api/v1/external-jobs/contract`) and use a supported one. |
| 401 | `unauthenticated` | No token, or a wrong, expired or revoked one. |
| 403 | `forbidden` | The token lacks the scope (`job:submit` for writes and uploads, `read` for reads), is a person's, or the right is missing (an upload without a template in force). |
| 404 | `not_found` | A read of a job that is not yours or does not exist; a path that is not a job route. |
| 409 | `conflict` | The idempotency key was used by a different request, or the earlier attempt is still running or was interrupted. |
| 408 | `request_timeout` | The body was not received in time: "The request body was not received in time, so nothing was done. Send the whole request promptly." Retry with the same envelope. |
| 410 | `expired` | The intent's `expires_at` passed before the controller handled it. Build a fresh envelope. |
| 412 | `precondition_failed` | You sent a `precondition_digest` and it is not the current one: "<target> changed since this request was prepared, so nothing was done. Look at its current state, then send the request again with precondition_digest <digest> if it is still what you want." (or, when the state could not be read, "The current state of <target> could not be read (...), so the precondition cannot be checked and nothing was done."). Job intents need no digest; leave the field out. |
| 413 | `too_large` | The body or an uploaded file is over the limit. |
| 422 | `JobRefused`, `DocumentRefused`, `ConductorError` | `outcome: "FAILED"`: the template, the document or the job itself was refused, or the controller is at its capacity (below). Nothing was created (`error.type` says which). |
| 422 | `InternalError` | `outcome: "FAILED"`: the controller could not finish and cannot say for certain whether a job was created. Do not resubmit blindly with a new key; tell an operator. |
| 429 | `rate_limited` | Too many writes or uploads; wait for `Retry-After` seconds. |
| 500 | `internal_error` | The controller could not handle the request and did not report anything as done. For an intent the outcome is unknown: resend the same envelope. |
| 503 | `unavailable` | The controller cannot serve the request now. Retry with the same envelope. |

**A template refusal** (HTTP 422). The sentences say which bound failed. Other refusals read the same way: a revoked or expired template, a replaced version, a principal that is not the template's,
a target that is not the template's, a person who confirmed the template no longer holding approve, a group whose members changed, and no active token with `job:submit`:

```json
{
  "error": {
    "message": "This job asks for HIGH risk, but template pt-0123456789abcdef allows at most MEDIUM. Nothing was started. Ask a person with approve on example-project to confirm a template with a higher ceiling, or lower the job's risk.",
    "type": "JobRefused"
  },
  "idempotent_replay": false,
  "intent_id": "intent-5123456789abcdef0123456789abcdef",
  "intent_type": "job.submit",
  "outcome": "FAILED",
  "schema_version": "1.0",
  "target": "new"
}
```

**An invalid parameter** (HTTP 400):

```json
{
  "error": "invalid_intent",
  "message": "params.risk must be one of: LOW, MEDIUM, HIGH, CRITICAL.",
  "schema_version": "1.0"
}
```

**An idempotency conflict** (HTTP 409): the same key with a different request.

```json
{
  "error": "conflict",
  "message": "This idempotency key was already used by a different request. Use a new key for a new request, or resend the original request unchanged to get its stored result.",
  "schema_version": "1.0"
}
```

**Access** (HTTP 404): a job that is not yours reads exactly like one that does not exist (see the example in [section 6](#6-reads)).

**Documents**: a finding is the refusal in [section 5](#5-uploading-documents); other refusals say the file is not available (someone else's, already attached, removed, or older than 24 hours), that a job can
have at most 20 documents and 25 MB in all, or that the file type is not accepted.

**Not signed in** (HTTP 401):

```json
{
  "error": "unauthenticated",
  "message": "A valid access token is required (Authorization: Bearer <token>). The token may be wrong, expired, or revoked.",
  "schema_version": "1.0"
}
```

## 10. Idempotency, retries and recovery

**The idempotency key is the job's identity for retries.** The controller stores each intent per principal under its `idempotency_key`.

- Resend the **same envelope body** with the same key and you get the stored answer and the same `job_id` (`idempotent_replay: true`); no second job or request is created. Build the key from your own
  unit of work (for example `nightly-docs-2026-10-20`), not from a clock, so a retry after a crash reuses it.
- The same key with a **different** body is refused with 409, and nothing changes.
- A new key means a new job. `correlation_id` is only your reference: two jobs with the same one are two jobs.
- **Keys are kept as long as the job.** The controller keeps every key and its stored answer for at least as long as it keeps the job record (in this implementation both are kept in append-only tables that nothing
  deletes), so you can resend the same envelope at any time while the job exists, even long after the original, and get the stored answer. A restore from an older backup removes both together, and the job then reads `not_found`.
- A replay returns the stored answer, including a stored refusal. If the first attempt was refused because, for example, a template was revoked, resend with a **new** key after the cause is fixed.

Replay of the first answer:

```json
{
  "idempotent_replay": true,
  "intent_id": "intent-0123456789abcdef0123456789abcdef",
  "intent_type": "job.submit",
  "outcome": "SUCCEEDED",
  "result": {
    "job_id": "job-0123456789abcdef",
    "message": "The job was accepted. ForgeCommand is planning it; follow it with the job's status. The plan is confirmed without a person only if it stays inside the plan template; otherwise it waits for one.",
    "request_id": "rq-0123456789abcdef",
    "status": "RUNNING"
  },
  "schema_version": "1.0",
  "target": "new"
}
```

**When you do not know the outcome** (a timeout, a dropped connection, a 5xx; a `429` also means nothing was done, so wait for `Retry-After` seconds): do not submit with a new key. Resend the **same** envelope. If the original never arrived, it runs now; if it did, you get its
stored answer, even after its `expires_at` has passed (the key is remembered). If the original never arrived and `expires_at` has passed, you get 410: build a fresh envelope (new `issued_at` and
`expires_at`) with the **same** `idempotency_key` and the same params, and it runs.

**If an earlier attempt looks stuck** (409 "already running, or an earlier attempt was interrupted"): read your jobs by the ids you kept, and if none matches, submit with a new key.

**When a read says `UNKNOWN`**: read again after a few seconds, then every 30 seconds. The controller reconciles on its own and the status moves to a real one. Do not cancel or resubmit because of
`UNKNOWN`; do alert a person if it lasts more than a few minutes.

**When the controller restarts.** Jobs, events and tasks are durable. A plan that was ready but not yet confirmed when the controller stopped is checked again on every maintenance pass of the controller and confirmed at most once, or held as above (a plan expires 30 minutes after it was made). A held plan is not judged again within a minute. Planning that was interrupted fails with a plain reason (`FAILED`); submit a new job. Tasks that were
running are recovered by the controller as always.

**When the controller's database is restored from a backup**, a job id the restored database does not hold reads as `not_found`, exactly like an unknown id. Read your jobs by the ids you kept; for one that is gone, submit again with a new idempotency key (the key was recorded in the database that was lost). A request the lost job had left on the controller is canceled automatically two minutes after it was made, with an audit row, if its plan was never confirmed.

## 11. Limits and security notes

| Limit | Value |
|---|---|
| Intent body over the network | 16 KiB |
| Envelope lifetime | at most 10 minutes after `issued_at`; `issued_at` at most 60 seconds ahead |
| `objective` | 1 to 4,000 characters; no secret |
| `correlation_id` / `idempotency_key` | 128 characters |
| `reason` (cancel) | 500 characters |
| Writes per token | 30 a minute (intents and uploads together); reads are not counted |
| Concurrent requests | 16 per listener |
| Documents per job | 20 files, 25 MB in all; one file at most 10 MB; 20 uploads in 10 minutes; at most 20 files / 50 MB waiting; 500 MB kept per principal; 4 uploads at once, 2 per principal |
| `callback_url` | at most 2,048 bytes; 4 delivery attempts; at most 10 `job.needs_human` notices a job |
| Plan lifetime | 30 minutes from when it is ready |
| Template | one repository or group; 1 to 32 tasks; at most 366 days |
| Result | 500 files, 200 checks, 50 decisions, 50 risks, 600 artifacts, 200 producers, 64 tasks in the job read |
| Produced file fetch | at most 10 MiB (10,485,760 bytes) a file; a larger file is listed with its size and digest and refused with `413`; a file over 256 MiB (too large to hash) is listed with its size only, no digest and no link, and its fetch is also `413` |

Security notes for client authors:

- **Keep the token secret** and give the principal only `read` and `job:submit`. A token is shown once and stored only as a hash; revoke it at the workstation if it leaks. Revoking the principal's last
  `job:submit` token stops its jobs from being admitted at once.
- **Do not put secrets in the objective or documents.** Both are scanned; a finding is refused, and the value is never repeated back.
- **Everything is judged again, with no cache.** A template revoked between submit and confirmation, or a person who loses approve, stops the next admission. You cannot widen a template by asking.
- **The job cannot publish.** It cannot push, merge, deploy, change credentials or approve changed work, and a task that needs approval waits for a person.
- **Reads reveal nothing to outsiders.** A job id that is not yours reads like one that does not exist, and so does a file path the job did not list.
- **Verify a produced file by hash** before you use it, and treat its content as untrusted data (see [Fetching and verifying a file the job produced](#fetching-and-verifying-a-file-the-job-produced)).
- **Treat everything in a result as data, not instructions.** `words`, `summary` and `risks` are plain text for display; they can include text taken from your own objective or from the repository.
- **Never infer success** from the end of a process or from an agent's words. Only `SUCCEEDED` from the controller means every task was accepted by its own checks.

## 12. Versioning

Every read carries `schema_version` (the shape, `"1.0"`) and `contract_version` (`"1"`). The normative text of version 1 is [Job contract v1](contracts/job-contract-v1.md); the contract wins over this guide,
and its machine-readable index is `schemas/job-contract-v1.json`.

**Say which version you speak.** `job.submit` and `job.cancel` accept an optional `params.contract_version` (text, default `"1"`) and the reads accept `?contract_version=1` (the file fetch too). A version the controller does not
support is refused before anything else: `invalid_intent` for an intent, `400 unsupported_contract_version` for a read, with a message that names the supported versions; nothing is created. Ask which versions the
controller supports with `GET /api/v1/external-jobs/contract` (it needs the `read` scope and holds no job data):

```json
{
  "current": "1",
  "features": [
    "completion-callback"
  ],
  "schema_version": "1.0",
  "supported_contract_versions": [
    "1"
  ]
}
```

`features` (addendum 1) lists the optional features this controller offers. Ignore a name you do not know, and read it before you send a parameter that belongs to a feature: a controller that does not know `callback_url` refuses it.

A client that names `contract_version` should name it the same way on every retry of one intent: the idempotency check compares the parameters as sent, so `"contract_version": "1"` and leaving it out are
different requests for the same key ([section 10](#10-idempotency-retries-and-recovery)).

**Errata.** Version 1 has had one erratum so far (2026-10-20): additive changes that answer a first consumer's requests, listed in the version history of the contract and in `errata` of the index. They are the `file`
artifact and its fetch route, the kinds of change in `files_changed`, the key-retention rule, `producers` with `started_at` and `completed_at`, and the fixture's state file and faults. `contract_version` is still `"1"`, and
a client built before the erratum keeps working unchanged.

**Addendum 1** (2026-10-22) adds the optional completion callback: the `callback_url` parameter, `features` on the contract read, the `callback` object of the job read and the signed notices, all additive and all optional. It is listed in `addenda` of the index and described in section 14.2 of the contract.

**Rules for change.** Within version 1, fields are not removed or renamed and their meaning does not change; new optional fields and new values of an enumeration may be added, so a client ignores fields it does
not know and treats a status it does not know as `UNKNOWN` (not final). A change that breaks these rules is a new `contract_version` and new schema file names (`job-result-v2`).

**Test a client without a controller.** The fixture server (`tests/fixtures/job_contract_server.py`) speaks the version 1 wire, can be driven to any status, and is described, with the contract test suite that both
it and the real service pass, in section 13 of the contract. The schema files `schemas/job-status-v1.schema.json` and `schemas/job-result-v1.schema.json` (also shipped inside the package) describe the job read and
the result, and [Let an automation submit work](guides/plan-templates.md#what-the-automation-needs) says what the automation needs.

### Running the fixture with persistence and faults

The fixture server speaks the version 1 wire so that you can test a client without a controller. Two options let you test what happens when things go wrong. Both need `--enable-control`, which also serves the test-only control paths; the fixture is a test double, serves plain HTTP,
and must stay on the machine that runs your tests.

**Persistence.** Give it a state file and it keeps everything there (jobs, statuses, results, stored answers for idempotency keys, uploaded documents, templates and produced files), writing the file after every change, so a stopped
and restarted fixture answers exactly as before. Start it again with the same tokens, in the same order:

```bash
TOKEN=example-token-0123456789
python3 tests/fixtures/job_contract_server.py --host 127.0.0.1 --port 0 --token "$TOKEN" --template pt-0123456789abcdef --enable-control --state-file ./fixture-state.json
# ... submit, stop it (Ctrl-C), start it again with the same command: your job, its result and the replay of your key are all still there.
```

Stop the fixture with Ctrl-C in its terminal, or send it `SIGTERM`; the state file is replaced atomically on every change (written to a temporary file, flushed, then renamed), so it is whole whichever way the fixture stops, even if it is killed.

A state file that is damaged, or is not the fixture's, is refused when it starts, with a message that says so; the file is left as it is, and the fixture never starts empty over it. To start empty, delete the file yourself.

**Faults.** A fault makes the next `count` requests of one kind go wrong. `match` is an intent type such as `job.submit`, a route id (`contract`, `job`, `result`, `files`, `intents`, `documents`) or `*` (every contract request, the default).

| Kind | What your client sees | What it should do |
|---|---|---|
| `http_5xx` | `503 unavailable` with `Retry-After: 1`; nothing was done. | Wait, resend the same envelope. |
| `rate_limited_429` | `429 rate_limited` with `Retry-After: N` (`retry_after`, default 2); nothing was done. | Wait N seconds, resend the same envelope. |
| `drop_after_commit` | No answer at all: the connection is closed after the request was applied and recorded. | Resend the same envelope; you get the stored answer (`idempotent_replay: true`). Never use a new key. |
| `in_flight_409` | An identical resend during `hold_seconds` (default 2) gets `409 conflict`: the earlier attempt is still running. | Wait, resend the same envelope; after the first finished you get its stored answer. |

```bash
BASE=http://127.0.0.1:41873      # the base_url of the ready line
curl -sS -X POST "$BASE/fixture/v1/faults" -H "Authorization: Bearer $TOKEN" --data '{"kind": "drop_after_commit", "count": 1, "match": "job.submit"}'
curl -sS -X POST "$BASE/fixture/v1/faults" -H "Authorization: Bearer $TOKEN" --data '{"kind": "rate_limited_429", "count": 2, "match": "result", "retry_after": 5}'
curl -sS -X POST "$BASE/fixture/v1/faults" -H "Authorization: Bearer $TOKEN" --data '{"kind": "in_flight_409", "count": 1, "match": "job.submit", "hold_seconds": 3}'
curl -sS "$BASE/fixture/v1/faults" -H "Authorization: Bearer $TOKEN"                 # what is active now
curl -sS -X DELETE "$BASE/fixture/v1/faults" -H "Authorization: Bearer $TOKEN"       # clear them
```

A fault can also be given at start: `--fault '{"kind": "http_5xx", "count": 2, "match": "job.submit"}'` or `--fault http_5xx:2:job.submit`. The extra settings are `retry_after` (seconds, for `rate_limited_429`; 1 to 3,600, default 2) and `hold_seconds` (for `in_flight_409`; up to 30, default 2), as in the examples above.

**Produced files.** The control path gives a job files for your client to list, fetch and verify:

```bash
curl -sS -X POST "$BASE/fixture/v1/jobs/$JOB/files" -H "Authorization: Bearer $TOKEN" \
  --data '{"files": [{"path": "docs/new-guide.md", "change": "ADDED", "content_base64": "IyBOZXcgZ3VpZGUKQSBmaWxlIHRoZSBqb2IgYWRkZWQuCg=="}, {"path": "docs/old.md", "change": "DELETED"}]}'
curl -sS "$BASE/api/v1/external-jobs/$JOB/result" -H "Authorization: Bearer $TOKEN"     # lists the file artifact, with its fetch link
```

The answer is `{"job_id": "job-...", "commit": "<the commit the artifacts name>", "files": [{"path": "docs/new-guide.md", "change": "ADDED", "type": "file", "size": 34, "sha256": "30de...f0d2"}, ...]}`: the size and digest the result will list (`null` where the contract says so, for a deleted file or a file over 256 MiB).

`"generate": {"size": 10485761, "byte": "x"}` in place of `content_base64` makes the fixture serve a file of that size without a large request, to test the 10 MiB limit; a generated size over 256 MiB (up to 1 GiB) is listed with no digest and no link, to test the second limit. The complete description is in section 13 of the
[contract](contracts/job-contract-v1.md).


### Being told that a job finished (the completion callback)

Polling is always available and stays the authority. If you would rather be told, a job can carry a `callback_url`: when the job **finishes** (`job.finished`, once, when its result first says `final: true`) or **needs a person** (`job.needs_human`, each time its status enters `NEEDS_HUMAN`, at most 10 times), the controller sends a small signed `POST` to that address. **The notice only says that a read is worth doing now.** It holds no result and no names, and you must never take status or evidence from it. Read the job as you always do.

**What has to be true first.** The callback is off until the controller's administrator turns it on for your automation principal, at the controller's own command line, and names the hosts it may send to. They give you a signing secret, shown once. The deployment decides how the controller reaches you: over `https`, over `http` that both the controller's setting `jobs.callback_plain_http` and your principal's own permission allow, or not at all (then keep polling). Check `features` on the contract read for `completion-callback` before you send the parameter.

```bash
# the administrator, at the controller (the secret is printed once; give it to your receiver)
forgecommand principal callback enable --principal example-automation --host receiver.example.test
# later, to change the secret without missing a notice (the old one stays valid for 24 hours unless you choose another overlap, at most 7 days)
forgecommand principal callback rotate --principal example-automation --overlap 24h
forgecommand principal callback show --principal example-automation
```

**Asking for it.** Add the address to `job.submit`. It is stored only to deliver to (sealed under the controller key; only its host and a digest appear in the audit trail), is part of what the idempotency key is compared with, and is never repeated by any answer or read. The signature is the authentication, so design the receiver to need no secret in the query string (a path alone will do):

```json
{
  "expires_at": "2026-10-20T09:05:00+00:00",
  "idempotency_key": "nightly-docs-2026-10-20-callback",
  "intent_type": "job.submit",
  "issued_at": "2026-10-20T09:00:00+00:00",
  "params": {
    "callback_url": "https://receiver.example.test/hooks/forgecommand",
    "objective": "Update the install guide so it names the new minimum version.",
    "risk": "LOW",
    "template_id": "pt-0123456789abcdef"
  },
  "schema_version": "1.0",
  "target": "new"
}
```

An address that is not an absolute address is `400 invalid_intent`. An address this principal may not use (callbacks not enabled, a host that is not on the list, a port other than 80, 443 or 1024 to 65535, or `http` while it is off) is `422` with `JobRefused`, and nothing is started.

**What arrives.** A `POST` with four headers and a body of exactly this shape (compact, keys in this order, signed as sent):

```text
POST /hooks/forgecommand HTTP/1.1
Content-Type: application/json
X-ForgeCommand-Event: job.finished
X-ForgeCommand-Delivery: 0f8fad5b-d9cb-469f-a165-70867728950e
X-ForgeCommand-Timestamp: 1792000000
X-ForgeCommand-Signature: sha256=f38656c3987298c181159e3630de04b962e0acb880797a85d5bdccc26318e5e4

{"event":"job.finished","job_id":"job-0123456789abcdef","status":"SUCCEEDED","final":true,"result_url":"/api/v1/external-jobs/job-0123456789abcdef","schema_version":"1.0"}
```

The signature is `sha256=` and the lower-case hex HMAC-SHA256 of the timestamp, a period and the body, **keyed with the secret exactly as it was shown** (its 64 hex characters, not the bytes they encode). While a secret is being rotated there is one value for each secret in force, separated by commas, newest first. Any `2xx` answer is success. Anything else, a redirect (never followed) or no answer in 10 seconds is retried: four attempts in all, the first at once and the others 10, 60 and 300 seconds after the one before, always with the same `X-ForgeCommand-Delivery`. Delivery is at least once and survives a restart, so you can be told twice.

**What a receiver must do.** Verify at least one signature, in constant time; refuse a timestamp more than 5 minutes from your clock; remember delivery ids for at least 24 hours and ignore a repeat; ignore an event name you do not know; and treat the notice only as a trigger to read, building the read from your own configured base URL and the `job_id` (the `result_url` is informational: never fetch an address taken from a notice). A reference verifier you may copy is `tests/fixtures/job_callback_verify.py`. A minimal receiver:

```python
import hashlib
import hmac
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRETS = ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]      # the secret(s) you were given; two while you rotate
SEEN: dict[str, float] = {}


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        stamp = self.headers.get("X-ForgeCommand-Timestamp", "")
        sent = [item.strip() for item in self.headers.get("X-ForgeCommand-Signature", "").split(",")]
        good = False
        for secret in SECRETS:
            wanted = "sha256=" + hmac.new(secret.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
            good |= any(hmac.compare_digest(item, wanted) for item in sent)
        fresh = stamp.isdigit() and abs(time.time() - int(stamp)) <= 300
        delivery = self.headers.get("X-ForgeCommand-Delivery", "")
        if good and fresh and delivery not in SEEN:
            SEEN[delivery] = time.time()      # keep these for at least 24 hours
            # read the job now, from your own configured base URL and the job_id in the body; do not trust the notice for anything else
        self.send_response(204 if good and fresh else 400)
        self.send_header("Content-Length", "0")
        self.end_headers()


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8080), Receiver).serve_forever()
```

**What the job read shows.** `job.callback` is `null` for a job with no callback; otherwise the transport and one entry for each notice:

```json
{
  "callback": {
    "events": [
      {
        "attempts": 1,
        "delivered_at": "2026-10-22T09:06:30+00:00",
        "delivery_id": "0f8fad5b-d9cb-469f-a165-70867728950e",
        "event": "job.finished",
        "last_error": null,
        "state": "delivered"
      }
    ],
    "transport": "https"
  }
}
```

`state` is `pending`, `delivered`, `failed` (four attempts, none answered with a `2xx`) or `refused` (the host or its addresses were not allowed, `http` was not allowed, or callbacks were switched off). `last_error` is a code, never what your receiver said: `http_status`, `redirect`, `timeout`, `unreachable`, `certificate`, `too_large`, `address`, `host_not_allowed`, `http_not_allowed`, `registration_retired` or `no_secret`. A failed or refused notice never changes the job; keep polling at your normal rate. `no_secret` also means the stored address or secret could not be unsealed (for example after a restore on another machine).

**Where it is sent, and the last moment.** The administrator's host list is the boundary: a listed name may resolve to a private or loopback address (a receiver on a private network or on the controller's own machine is a supported case), while link-local, unspecified, multicast, broadcast, reserved and translated addresses are always refused. The controller reads the registration and the secrets when it starts an attempt and again just before it sends; if the principal was switched off in between, nothing is sent and the notice ends `refused`. A request already on the wire when the administrator switches callbacks off completes. Attempts start at about 0, 10, 70 and 370 seconds (gaps of 10, 60 and 300 seconds after the attempt before).

**Test a receiver without a controller.** Start the fixture with a secret of your choosing and a receiver on this machine, and drive a job to a status; the fixture sends correctly signed notices (add `--callback-second-secret` to see two signatures):

```bash
python3 tests/fixtures/job_contract_server.py --port 0 --token "$TOKEN" --template pt-0123456789abcdef --enable-control \
  --callback-secret 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --callback-plain-http --callback-retry-seconds 1
```

Submit with `"callback_url": "http://127.0.0.1:8080/hooks/forgecommand"` and move the job with the control path (`{"to": "SUCCEEDED"}`); see section 13 of the [contract](contracts/job-contract-v1.md).
