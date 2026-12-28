# Job contract v1

The contract between an **automation client** and a **controller** for bounded work: the client asks for a job, follows it, reads its result, and can stop it. This is the normative text. The how-to guide
([Jobs API](../jobs-api.md)) explains the same API with more narrative; where the two differ, this document wins.

Contents: [1 Status of this document](#1-status-of-this-document) · [2 Scope](#2-scope) · [3 Transport and authentication](#3-transport-and-authentication) · [4 Version negotiation](#4-version-negotiation) ·
[5 Intents](#5-intents) · [6 Documents](#6-documents) · [7 Reads](#7-reads) · [8 The job state machine](#8-the-job-state-machine) · [9 The result packet](#9-the-result-packet) · [10 Errors](#10-errors) ·
[11 Idempotency, retries, timeouts and recovery](#11-idempotency-retries-timeouts-and-recovery) · [12 Security considerations](#12-security-considerations) · [13 Conformance](#13-conformance) ·
[14 Change policy and version history](#14-change-policy-and-version-history)

## 1. Status of this document

| | |
|---|---|
| Contract | `job-contract`, version `1` (`contract_version: "1"`) |
| Shape version | `schema_version: "1.0"` on every body |
| Status | Published. Frozen for version 1: only additive changes (section 14). Current text: version 1, errata 1 (2026-10-20) and addendum 1 (2026-10-22), listed in section 14 |
| Machine-readable parts | `schemas/job-contract-v1.json` (the index), `schemas/job-status-v1.schema.json`, `schemas/job-result-v1.schema.json` |
| Fixture server | `tests/fixtures/job_contract_server.py` (section 13) |
| Reference verifier | `tests/fixtures/job_callback_verify.py`, a receiver's check of a completion callback (addendum 1, section 14.2) |
| Reference implementation | ForgeCommand, `docs/jobs-api.md` is its how-to guide |

**Conformance language.** The words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119 and RFC 8174, and only when they are written in capital letters. A **client** is the program that
calls the API; a **controller** is a program that serves it (ForgeCommand, or the fixture server for tests). A requirement on a client is a requirement on a program that wants to be correct against any
controller; a requirement on a controller is what a client may rely on.

**What is normative.** The prose rules, the tables and the machine-readable index are normative. The examples are illustrations that obey the rules; the test suite checks that every JSON example parses
and that the examples that are responses validate against their schemas. If a schema file and the prose disagree about a shape, the schema file wins; if the index and the prose disagree about a route, an
intent parameter, a status, an error code or a limit, the index wins and the prose has a defect to report.

**Names used in examples.** The repository `example-project`, the automation principal `example-automation`, a controller at `https://controller.example.test`, and identifiers with readable placeholder digits.

## 2. Scope

**A job** is a piece of work, described in words, that an automation principal asks a controller to do in one registered repository (or one repository group). The controller records it durably, plans it,
runs the plan's tasks on its workers, checks the results with its own checks, and reports a **status** and a **result** that it derives from its own records.

**Roles.**

| Role | What it does |
|---|---|
| Client | An automation principal's program. Submits a job, follows its status, reads its result, may cancel it. Holds a bearer token with the scopes `read` and `job:submit`. |
| Controller | Judges every request, owns the durable records, plans and runs the work, derives the status and the result. The only source of truth about a job. |
| Person | Someone with authority on the controller. Confirms the plan template once, in advance; decides the plans and the changed work that the template does not cover. A client cannot act as a person. |

**The plan template.** A person confirmed, in advance, the bounds inside which this client's jobs may run: the repository, the highest risk, the paths the work may change, the checks every plan must run, the highest
capability tier, the most tasks and an expiry. A client names a template by id on every submit and cannot create, widen or change one. The controller judges the template when the job is submitted and judges it,
with the plan, again when the plan is ready; only if both pass is the plan confirmed without a person.

**What a controller never does for a job.** A job never pushes, merges, publishes or deploys anything, never changes credentials or settings, never reaches another repository, and never approves changed work. Those
stay with people and are separate steps on the controller. A task that needs a person's approval makes the job `NEEDS_HUMAN`.

**What a client MUST NOT assume.** Process exit, a worker's words and an agent's summary are never acceptance evidence. A job is `SUCCEEDED` only when the controller's own records say that every task was accepted.
Anything the controller cannot determine is `UNKNOWN`, which is never success.

**Out of scope for version 1.** Push or subscribe notifications; a job list route; changing a job after it is submitted; a client library; per-template usage counters. A client keeps the ids it submitted.

## 3. Transport and authentication

**Base URL.** The controller's authenticated listener, for example `https://controller.example.test`. Every route in this contract is under `/api/v1/`. A client MUST use HTTPS to any controller that is not on
the same machine (the fixture server speaks plain HTTP on `127.0.0.1` for tests only).

**Authentication.** Every request MUST carry `Authorization: Bearer TOKEN`. The token belongs to one automation principal and is issued by a person at the controller. A request without a token, or with a token that
is wrong, expired or revoked, is refused with 401.

**Scopes.** A token holds scopes; this contract uses two.

| Scope | Allows |
|---|---|
| `read` | The three reads (section 7): the contract, a job, a result. |
| `job:submit` | `POST /api/v1/intents` with `job.submit` and `job.cancel`, and `POST /api/v1/documents`. Only an automation principal can hold it. |

A token that lacks the scope of a route is refused with 403 (`forbidden`). A client SHOULD hold exactly these two scopes and no others.

**Content.** Requests and responses are UTF-8. An intent is `Content-Type: application/json`; an upload is the raw file. Every response from the controller is a JSON object with `Content-Type: application/json`
and `Cache-Control: no-store`; a client MUST NOT cache a response. A client MUST ignore response fields it does not know (section 14).

**Origin and Host.** A client that is not a browser MUST NOT send an `Origin` header. The controller accepts a request that has none and refuses a cross-origin one with 403. The `Host` header MUST be one the
controller's listener allows (normally the controller's own name); a missing, malformed or unlisted one is refused with `400 invalid_intent` (on a read as well as on a write).

**Body limits.** An intent body is at most 16 KiB (16,384 bytes) and MUST be sent with `Content-Length`; chunked bodies are refused. A larger body is refused with 413 before it is read. See section 3.1 for all limits.

**Rate limits.** A token may write 30 times a minute (intents and uploads together, counted whether or not they are accepted). Reads are not counted. At most 16 requests are served at once per listener; beyond that a
request is `503 unavailable`. A write over the rate limit is `429 rate_limited` with a `Retry-After` header (seconds); the client MUST wait at least that long.

**Timeouts.** These are guidance, not limits of the contract, and are not in the index: a client SHOULD use a connection timeout of at most 10 seconds and a read timeout of at most 30 seconds. A controller that does not receive a request body promptly answers 408 (`request_timeout`) and
does nothing.

### 3.1 Limits

| Limit | Value |
|---|---|
| Intent body | 16 KiB |
| Envelope lifetime | `expires_at` at most 10 minutes (600 seconds) after `issued_at`; `issued_at` at most 60 seconds in the future of the controller's clock |
| `objective` | 1 to 4,000 characters |
| `correlation_id`, `idempotency_key` | 1 to 128 characters |
| `reason` (cancel) | at most 500 characters |
| `document_ids` | at most 20 |
| Writes per token | 30 a minute |
| Concurrent requests | at most 16 served at once per listener |
| One document | at most 10 MB; name at most 200 characters |
| Documents per job | at most 20 files and 25 MB in all |
| Uploads | at most 20 uploads in 10 minutes (600 seconds) per principal; at most 4 uploads at once per listener and 2 at once per principal |
| Documents kept | at most 20 documents and 50 MB waiting (uploaded and not yet attached) per principal; at most 500 MB kept per principal in all; a document not attached within 24 hours is deleted |
| Plan lifetime | 30 minutes from when the plan is ready |
| Job read | at most 64 tasks and 8 `needs` |
| Result | at most 500 files, 200 checks, 50 decisions, 50 risks, 600 artifacts; `summary` at most 2,000 characters |

## 4. Version negotiation

**Two version numbers.** `schema_version` (`"1.0"`) is the shape of a body and is the same on requests and responses. `contract_version` (`"1"`) is the version of this contract. Responses that describe a job
carry `contract_version`. A client says which contract version it speaks; a controller says which it supports.

**The contract read.** `GET /api/v1/external-jobs/contract` returns the versions the controller supports. It needs authentication and the `read` scope, holds no job data, and cannot be confused with a job
route (a job id always starts `job-`).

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

| Field | Meaning |
|---|---|
| `supported_contract_versions` | Every contract version the controller serves, as text, in ascending order. |
| `current` | The version the controller answers with when a request names none. It is always one of the supported versions. |
| `features` | Addendum 1. The optional features this controller offers, as a list of names (today `completion-callback`, section 14.2). A client MUST ignore a name it does not know and MUST read this before it sends a parameter that belongs to a feature. A controller that offers a feature lists it even where the feature cannot be used (a callback needs an administrator's opt-in); the refusal of the request then says why. |

**Naming a version.**

- `job.submit` and `job.cancel` accept an optional `params.contract_version`, a string. The default is `"1"`.
- Both job reads (`/external-jobs/{job_id}` and `/external-jobs/{job_id}/result`) and the contract read accept an optional query option `?contract_version=1`.

**Rules.**

- **V1.** A controller MUST refuse a version it does not support before it does anything else with the request: for an intent, with `400` and the error `invalid_intent`; for a read, with `400` and the error
  `unsupported_contract_version`. The message names the supported versions. Nothing is created or changed, and an intent refused this way does not use up its idempotency key.
- **V2.** Only a string that is exactly one of the supported versions is accepted. `""`, `"1.0"`, `"01"`, a number, `true`, `null` and a list are refused.
- **V3.** A read refuses an unsupported version even when the job does not exist or is not the caller's: the version is checked before the job is looked up.
- **V4.** A client SHOULD call the contract read once when it starts (or when it reconnects after an outage), and MUST NOT proceed if its version is not in `supported_contract_versions`.
- **V5.** A client that names `contract_version` MUST name it the same way on every retry of one intent (section 11, rule I3): `contract_version: "1"` and leaving it out are different requests as far as the
  idempotency check is concerned, even though they mean the same.
- **V6.** A response to a request that named no version, or version `1`, MUST carry `contract_version: "1"` and `schema_version: "1.0"`.
- **V7.** The query option is the only option a job read accepts. Any other option, or `contract_version` given twice, is `400 invalid_request`.

A refused read:

```json
{
  "error": "unsupported_contract_version",
  "message": "The job contract version '2' is not supported, so nothing was done. This controller supports: 1. Send contract_version as one of those (as text), or leave it out to get the default, then try again.",
  "schema_version": "1.0"
}
```

A refused intent:

```json
{
  "error": "invalid_intent",
  "message": "The job contract version '2' is not supported, so nothing was done. This controller supports: 1. Send contract_version as one of those (as text), or leave it out to get the default, then try again.",
  "schema_version": "1.0"
}
```

How the contract changes (additive within version 1, a breaking change is version 2 with new schema files) is in section 14.

## 5. Intents

Every write is an **intent**: one JSON object sent to `POST /api/v1/intents`. This contract uses two intent types, `job.submit` and `job.cancel`. (A controller offers other intent types to other callers; a
client MUST NOT send them, and the controller refuses an automation principal that does.)

### 5.1 The envelope

| Field | Required | Type | Rule |
|---|---|---|---|
| `schema_version` | yes | string | Exactly `"1.0"`. |
| `intent_type` | yes | string | `job.submit` or `job.cancel`. Any other value is refused with `400 invalid_intent`. |
| `target` | yes | string, 1 to 256 characters | `"new"` for `job.submit`; the job id for `job.cancel`. |
| `params` | yes | object | The parameters of the intent type (sections 5.2 and 5.3). Any field not listed is refused. |
| `idempotency_key` | yes | string, 1 to 128 characters | Letters, digits and `. _ : -`, starting with a letter or digit. Section 11. |
| `issued_at` | yes | string | ISO 8601 with a time zone (`Z` or an offset). At most 60 seconds ahead of the controller's clock. |
| `expires_at` | yes | string | ISO 8601 with a time zone, after `issued_at` and at most 10 minutes later. An intent that reaches the controller after this is refused as expired (`410 expired`), unless it is a replay (section 11). |
| `precondition_digest` | no | string, 64 hex characters | Not used by job intents. A client SHOULD leave it out. If sent, it is part of what the idempotency key is compared with. |

No other envelope field is accepted. Timestamps are compared in UTC.

**Times (E1).** A client MUST set `issued_at` to the current UTC time when it builds the envelope (a retry gets a fresh one) and `expires_at` at most 10 minutes later (5 minutes is a good value). **The times in
the examples of this document are placeholders**: an envelope copied literally is refused as expired (`410 expired`) by any controller whose clock is not that of the example.

### 5.2 `job.submit`

`target` is `"new"`. The repository (or group) is the template's; it is never a parameter.

| Param | Required | Type | Rule |
|---|---|---|---|
| `template_id` | yes | string | The plan template, `pt-` and 16 hex characters. |
| `objective` | yes | string, 1 to 4,000 characters | What to do, in words. Refused if it looks like it holds a secret (a key, a token or a password); the value is not repeated in the answer. |
| `risk` | yes | string | `LOW`, `MEDIUM`, `HIGH` or `CRITICAL` (upper case). Must not be above the template's ceiling. |
| `correlation_id` | no | string, 1 to 128 characters | `A-Za-z0-9._:-`. The client's own reference: stored, echoed in every read, never used to find duplicates. |
| `document_ids` | no | array of up to 20 different strings | Ids of documents the principal uploaded and has not attached (section 6), each `doc-` and 16 hex characters. All or none are attached. |
| `contract_version` | no | string | Section 4. Default `"1"`. |
| `callback_url` | no | string, at most 2,048 bytes | Addendum 1 (section 14.2). An absolute `https` address to which the controller sends a signed notice when the job finishes or needs a person; `http` only where the deployment and the principal both allow it. Read `features` (section 4) before sending it. It is never returned by any read. |

Request:

```json
{
  "expires_at": "2026-10-20T09:05:00+00:00",
  "idempotency_key": "nightly-docs-2026-10-20",
  "intent_type": "job.submit",
  "issued_at": "2026-10-20T09:00:00+00:00",
  "params": {
    "contract_version": "1",
    "correlation_id": "nightly-docs-2026-10-20",
    "objective": "Update the install guide so it names the new minimum version.",
    "risk": "LOW",
    "template_id": "pt-0123456789abcdef"
  },
  "schema_version": "1.0",
  "target": "new"
}
```

Answer, HTTP 200. `result.status` is the job's status at that moment; it is usually `PLANNING` or `RUNNING`. When the answer is `SUCCEEDED` the job exists: the client MUST keep `result.job_id`.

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

| Field | Meaning |
|---|---|
| `schema_version`, `intent_type`, `target` | Echo the request. |
| `intent_id` | The controller's id for this intent, `intent-` and 32 hex characters. |
| `outcome` | `SUCCEEDED` or `FAILED`. |
| `idempotent_replay` | `true` if this is the stored answer of an earlier identical request, `false` for a first run. |
| `result.job_id` | The job, `job-` and 16 hex characters. Use it for every read and for `job.cancel`. |
| `result.request_id` | The controller's request for the job, `rq-` and 16 hex characters. For support, not for reads. |
| `result.status` | A status from section 8. |
| `result.message` | Plain words for a person. A client MUST NOT parse it. |

A refusal creates no job (section 10). A submit that was accepted and then refused by the template is HTTP 422 with `outcome: "FAILED"`; a malformed one is HTTP 400.

### 5.3 `job.cancel`

`target` is the job id. Only the job's own principal may cancel it; anyone else gets the same refusal as for a job that does not exist.

| Param | Required | Type | Rule |
|---|---|---|---|
| `reason` | no | string, at most 500 characters | Recorded with the cancel. |
| `contract_version` | no | string | Section 4. Default `"1"`. |

What a cancel does depends on how far the job has got.

| Stage | When | Effect |
|---|---|---|
| `before_confirm` | The plan has not been confirmed. | The request is canceled and nothing was started. The job reads `CANCELLED`. |
| `after_confirm` | The plan was confirmed. | Every task that has not ended is canceled by the controller's own task cancellation. Work already done and results already recorded are kept and listed in the result's `preserved`. A task that is still stopping keeps the result's `final` false until it has stopped. |
| (already final) | The job already ended as `SUCCEEDED` or `FAILED`. | Nothing is left to stop. The answer is `already_cancelled: false`, `stage: "after_confirm"`, `cancelled_tasks: []` and `not_cancelled_tasks: []`. The cancel is recorded (a `CANCEL_REQUESTED` decision appears in the result), the status stays `SUCCEEDED` or `FAILED`, and the result's `preserved` is non-null from then on (it lists the job's tasks, attempts and commits). A second cancel is then `already_cancelled: true`. |
| (already canceled) | A cancel was already accepted. | Nothing changes (`already_cancelled: true`). |

Request:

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
  "target": "job-0123456789abcdef"
}
```

Answer, HTTP 200:

```json
{
  "idempotent_replay": false,
  "intent_id": "intent-1123456789abcdef0123456789abcdef",
  "intent_type": "job.cancel",
  "outcome": "SUCCEEDED",
  "result": {
    "already_cancelled": false,
    "cancelled_tasks": [
      "task-0123456789abcdef-step-0"
    ],
    "job_id": "job-0123456789abcdef",
    "message": "Cancel requested for 1 task(s); work already done is kept and listed in the job's result.",
    "not_cancelled_tasks": [],
    "stage": "after_confirm"
  },
  "schema_version": "1.0",
  "target": "job-0123456789abcdef"
}
```

| Field | Meaning |
|---|---|
| `result.already_cancelled` | `false` for a cancel that was just accepted. |
| `result.stage` | `before_confirm` or `after_confirm`. |
| `result.cancelled_tasks` | The ids of the tasks the controller asked to stop. |
| `result.not_cancelled_tasks` | The ids of tasks it could not stop yet; a person can cancel them. |
| `result.job_id`, `result.message` | As for submit. |

A second cancel of the same job with a new key is accepted and changes nothing (HTTP 200):

```json
{
  "idempotent_replay": false,
  "intent_id": "intent-2123456789abcdef0123456789abcdef",
  "intent_type": "job.cancel",
  "outcome": "SUCCEEDED",
  "result": {
    "already_cancelled": true,
    "job_id": "job-0123456789abcdef",
    "message": "This job was already canceled, so nothing changed. Its status and what was kept are in the job's result."
  },
  "schema_version": "1.0",
  "target": "job-0123456789abcdef"
}
```

An unknown job id, or a job that belongs to another principal, is HTTP 422 `outcome: "FAILED"` with the words "is not known to you" (section 10).

## 6. Documents

A job can carry documents (text, Markdown, CSV and JSON files, source code written as text, PDFs, and PNG, JPEG, WebP and GIF pictures) that the planner reads with the objective. Upload each one first, then name
the ids in `document_ids` of `job.submit`.

**Upload.** `POST /api/v1/documents`; the raw file is the body.

| Header | Rule |
|---|---|
| `Authorization` | Bearer token with the scope `job:submit`. |
| `Content-Length` | Required. Chunked bodies are refused. |
| `X-ForgeCommand-Document-Name` | The file name, UTF-8, percent-encoded, at most 200 characters decoded. Required. |
| `Content-Type` | Only a hint. The controller decides what the file is from its content. |

The principal MUST also have at least one plan template in force; without that, or without the scope, the upload is `403 forbidden`. The limits are those of section 3.1: one file is at most 10 MB; a principal may upload at most 20 files in 10 minutes
(`429 rate_limited` beyond that), have at most 4 uploads at once per listener and 2 at once per principal (`429`), have at most 20 documents and 50 MB waiting, and keep at most 500 MB in all. The controller also decides the
file's type from its content and scans it for secrets. An empty file is `400 invalid_intent`, a file over the limit is `413 too_large`.

Answer, HTTP 200:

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

| Field | Meaning |
|---|---|
| `document_id` | `doc-` and 16 hex characters. |
| `digest` | SHA-256 of the file, 64 hex characters. The result's `artifacts` repeats it for the attached document. |
| `media_type`, `name`, `size` | What the controller decided the file is, the name as stored, and its size in bytes. |
| `scan.status` | `clean`, `findings` (lines and kinds are listed, never the secret) or `not_scanned` (pictures, and a PDF whose text could not be read). |
| `scan.findings`, `scan.needs_confirmation`, `scan.summary` | What was found. |

**Ownership and attaching.**

- **D1.** The uploader owns the document. Only that principal can attach it, only to its own job, and only once.
- **D2.** A document that is not attached within 24 hours is deleted.
- **D3.** `job.submit` attaches all of `document_ids` or none. An id that is someone else's, already attached, removed, older than 24 hours or unknown is refused (`422`, `error.type` `DocumentRefused`) and nothing is created.
- **D4.** A document with secret-scan findings is refused for a job (`422 JobRefused`): a job has no person to choose "send anyway", so a finding fails closed. The client MUST remove the secret, upload again, and
  submit again with a new idempotency key.
- **D5.** The job read lists the attached ids in `document_ids`, and the result lists each as an artifact `{"kind": "document", "ref": <id>, "sha256": <digest>}`.

A file with findings (HTTP 200, `scan.status` is `findings`) and the refusal when a job tries to carry it (HTTP 422):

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

## 7. Reads

Four routes, all `GET`, all needing the `read` scope. The first three accept only the option `?contract_version=1` (section 4); the file fetch (section 7.3) also takes `commit` and `path`.

| Route | Returns | Schema |
|---|---|---|
| `GET /api/v1/external-jobs/contract` | The supported versions (section 4). | (the object in section 4) |
| `GET /api/v1/external-jobs/{job_id}` | The job and its status. | `schemas/job-status-v1.schema.json` |
| `GET /api/v1/external-jobs/{job_id}/result` | The result packet. | `schemas/job-result-v1.schema.json` |
| `GET /api/v1/external-jobs/{job_id}/files` | The bytes of one file the job produced (errata 1, section 7.3). | (the file itself) |

`job_id` is `job-` and 16 lower-case hex characters; any other path under `/api/v1/external-jobs/` is `404 not_found`. There is no list route in version 1: a client keeps the ids it submitted.

**Who may read.** The job's own principal. A person who may read every repository the job's target covers, an administrator and the controller's local console may read it too. **Anyone else, including another automation
principal, gets `404 not_found` with exactly the answer given for a job that does not exist.**

**Reads are safe.** A read never changes a job and a client MAY repeat it at any time. The status is derived on every read from the controller's records; it is never stored and never taken from an agent.

### 7.1 The job read

| Field | Type | Meaning |
|---|---|---|
| `schema_version`, `contract_version` | string | `"1.0"` and `"1"`. |
| `job.job_id` | string | The job. |
| `job.correlation_id` | string or `null` | The client's reference. |
| `job.template_id`, `job.template_version` | string, integer | The template version the job was admitted under. |
| `job.target` | object | `{"kind": "repository" or "group", "id": ...}`. |
| `job.risk` | string | The risk the job asked for. |
| `job.status` | string | A status from section 8. |
| `job.reason` | string or `null` | One sentence in plain words about the status. |
| `job.needs` | array of strings | When `NEEDS_HUMAN` because the plan did not pass the template: the refusal sentences (at most 8). Otherwise `[]`. |
| `job.request_id`, `job.plan_id` | string, string or `null` | The controller's request and plan. `plan_id` is `null` until planning has started. |
| `job.tasks` | array | At most 64 `{task_id, state, words}` from the controller's task records. `state` is the controller's own task state name (an open set; display it, do not branch on it); `words` is its plain-words version. |
| `job.document_ids` | array of strings | The documents attached. |
| `job.created_at`, `job.updated_at` | string | UTC timestamps. `updated_at` is the newest of the job's records. |
| `job.started_at` | string or `null` | Errata 1. When the first attempt of any of the job's tasks started, from the controller's attempt records (rule R7). `null` until an attempt has started. |
| `job.completed_at` | string or `null` | Errata 1. When the job became final: set once `status` is final and no task is still stopping (section 8.2), otherwise `null`. Taken from the controller's records (rule R7). |
| `job.callback` | object or `null` | Addendum 1. `null` when the submission asked for no callback. Otherwise `{"transport": "https" or "http", "events": [...]}`, where each event is `{event, delivery_id, state, attempts, last_error, delivered_at}` (section 14.2, rule K12). It never holds the address. |

Every accepted job has its own tasks (a clarification within errata 1, which changes no field, rule or error). Two jobs never share a task, a plan or an attempt, even when they have the same objective, the same repository state and are submitted in the same second, so canceling one job never stops the other's work and a candidate recorded for one is never recorded for the other. A job is a new piece of work for each accepted submission; sending the same idempotency key again (section 11) is not a new submission and returns the same job and the same tasks. A client does not need to make objectives distinct to keep jobs apart.

A job being planned (HTTP 200):

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "nightly-docs-2026-10-20",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-0123456789abcdef",
    "needs": [],
    "plan_id": "wp-0123456789abcdef",
    "reason": "The controller is preparing a plan for the job.",
    "request_id": "rq-0123456789abcdef",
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

A job that is running:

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
    "plan_id": "wp-0123456789abcdef",
    "reason": null,
    "request_id": "rq-0123456789abcdef",
    "risk": "LOW",
    "started_at": "2026-10-20T09:01:10+00:00",
    "status": "RUNNING",
    "target": {
      "id": "example-project",
      "kind": "repository"
    },
    "tasks": [
      {
        "state": "RUNNING",
        "task_id": "task-0123456789abcdef-step-0",
        "words": "Being worked on"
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

### 7.2 The result read

The result is described in section 9. It is available at every stage: before the job is final it is partial (`final: false`).

### 7.3 The file fetch (errata 1)

`GET /api/v1/external-jobs/{job_id}/files?commit=<commit>&path=<path>` returns the bytes of one file that the job produced. A client does not build this request by hand: it follows the `fetch` link of a `file`
artifact in the result (section 9.1), which is this route with both options filled in and the path percent-encoded. The route exists so that a client can verify a produced file by hash without being given
access to the repository.

| Part | Rule |
|---|---|
| Scope and access | `read`, and exactly the access of the other reads (section 7): the job's own principal, a person who may read what the target covers, an administrator, the local console. Anyone else gets `404 not_found`. |
| Options | `commit` (a full, lower-case git commit id of 40 or 64 hex characters) and `path` (relative to the repository root), both required, each given once. `contract_version` is accepted as on every read. Any other option is `400 invalid_request`. |
| Success | `200` with `Content-Type: application/octet-stream`, `Content-Length`, `Cache-Control: no-store` and `X-Content-SHA256`, the lower-case hex SHA-256 of the body. The body is the file exactly as stored in git: nothing is decoded, translated or compressed. |
| Not listed | `404 not_found` (below). |
| Too large | `413 too_large` for a file over 10 MiB (10,485,760 bytes; `limits.result.file_fetch_bytes_max` in the index). The file is still listed with its size and digest; the plain-words message says to read it from the repository. A file over 256 MiB (`limits.result.file_hash_bytes_max`) is too large for the controller to hash: it is listed with its `size`, `sha256: null` and no `fetch` link, and a fetch of that pair by hand is still `413 too_large` (not `404`), with a message that says it is too large to hash. |
| Unreadable | `500 internal_error`, and nothing is sent, if the controller cannot read the file from the repository or the bytes no longer match the digest it listed. |
| Not a job | A job that does not exist, or is not the caller's, is `404 not_found` before the options are looked at, exactly like the other reads. A missing `commit` or `path` on a job that is the caller's is `400 invalid_request`. |

**Rules.**

- **F1.** The route serves only a (`commit`, `path`) pair that appears among **that job's own** `file` artifacts (section 9.1). It is never a general read of the repository: another job's commit, another
  commit of the same job, a path the job did not change, a deleted file, a directory, a symbolic link and a submodule are all not served.
- **F2.** Everything that is not served is the same `404 not_found`, with the same body, whether or not the path exists in the repository, so a client cannot use the route to find out what a repository holds.
  This includes `..` and `.` parts, an empty part, an absolute path, a backslash, a control character, and a commit that is not a full lower-case id: such a request is `404`, not `400`.
- **F3.** The bytes are read from the git object of the commit, never from a working tree. The size and the digest in the artifact are computed from the same object, so a client that fetches the link gets
  bytes whose SHA-256 equals the artifact's `sha256` and the header `X-Content-SHA256` (rule R8).
- **F4.** The fetch is a read (rule I9): it takes no precondition, creates no intent, changes nothing and may be repeated at any time. It is subject to the same rate limits as the other reads.
- **F5.** A symbolic link and a submodule entry are listed (section 9.1) but never read, followed or served; their artifact has no `fetch` link.

A fetch that is not served (HTTP 404):

```json
{
  "error": "not_found",
  "message": "That file is not one of this job's produced files. Use the fetch link of a file artifact in the job's result.",
  "schema_version": "1.0"
}
```

A file over the limit (HTTP 413):

```json
{
  "error": "too_large",
  "message": "This file is 10,485,761 bytes, more than the 10,485,760 bytes the fetch route serves, so it was not sent. Its size and SHA-256 are in the job's result; read it from the repository instead.",
  "schema_version": "1.0"
}
```

A request that names no file (HTTP 400):

```json
{
  "error": "invalid_request",
  "message": "Name the file with ?commit=<commit>&path=<path>, as the fetch link of a file artifact in the job's result does.",
  "schema_version": "1.0"
}
```

## 8. The job state machine

```
                  plan ready and inside the template
                       |                                      every task accepted
 job.submit            v                                  +-----------------------> SUCCEEDED   (final)
 ---------> QUEUED --> PLANNING ----------------------> RUNNING --+
                           |                              ^  |    |  a task fails
                           | plan outside the template,   |  |    +-----------------------> FAILED      (final)
                           | or a person is needed        |  |    |
                           v                              |  |    |  cancel, or a person
                      NEEDS_HUMAN ------------------------+  |    +-----------------------> CANCELLED   (final)
                       (a person decides)    plan confirmed  |
                                                             v
                                                          BLOCKED     (a task is blocked or stalled;
                                                                       it may clear, or need an operator)

 UNKNOWN is not a step on the way: it is what a read says when the controller cannot say. Any
 non-final status can read UNKNOWN, and a job that reads UNKNOWN can read any non-final status
 (or a final one) next. It is never success and never final.

 final:      SUCCEEDED   FAILED   CANCELLED
 not final:  QUEUED   PLANNING   NEEDS_HUMAN   RUNNING   BLOCKED   UNKNOWN
```

The diagram shows the usual path. The table of allowed moves in section 8.3 is the exact rule; the diagram leaves out arrows that the table has (any non-final status can end as `FAILED` or `CANCELLED`).

### 8.1 Statuses

| Status | Meaning | Final | What the client does |
|---|---|---|---|
| `QUEUED` | Recorded and not yet being planned. | no | Poll. |
| `PLANNING` | A plan is being prepared, or is ready and is being judged against the template. | no | Poll. |
| `NEEDS_HUMAN` | A person must decide: the plan did not pass the template (`needs` says why), or changed work needs a person's approval, or a plan template confirmed a high-risk plan and its tasks are held until an administrator releases it, or a person approved a change but nothing is merged or published. | no | Tell a person; poll slowly. A plan that waits for a person expires 30 minutes after it was made, and then the job reads `FAILED`. |
| `RUNNING` | The plan was confirmed and its tasks are queued, running or being checked. | no | Poll. |
| `BLOCKED` | A task is blocked, stalled or policy-blocked. `reason` says which. It may clear by itself or need an operator. | no | Poll slowly; alert a person if it lasts. |
| `UNKNOWN` | The controller cannot say: a task is reconciling or diverged, a state is not one it maps, or a record could not be read. **Never success.** | no | Read again shortly. Do not cancel and do not resubmit because of it. |
| `SUCCEEDED` | Every task is accepted in the controller's records. | yes | Read the result. Publication, if any, is a separate manual step on the controller. |
| `FAILED` | Planning failed, or the plan expired before anyone confirmed it, or tasks failed the controller's checks. | yes | Read `reason` and the result. To try again, submit a new job with a new key. |
| `CANCELLED` | The job was canceled (by the client, or a person discarded its plan or canceled its tasks). Work already done is kept. | yes | Read `preserved` in the result. |

### 8.2 Final

- **S1.** The set of final statuses is `SUCCEEDED`, `FAILED` and `CANCELLED`. The result's `final` is `true` only for these, **and for `CANCELLED` only once no task is still stopping**: a job whose status
  is `CANCELLED` but whose result says `final: false` has tasks that have been told to stop and have not. A client MUST use the result's `final` flag, not the status alone, to decide that a job has ended.
- **S2.** A client MUST stop polling when the result says `final: true`.
- **S3.** A controller MUST NOT move a job out of a final status by itself. If a person with authority on the controller reopens finished work (for example by retrying a failed task), a controller MAY report
  a later non-final status; a client that reads a job again (for example after a restart) MUST accept what it reads.

### 8.3 Allowed moves

A status can change between two reads. A client MAY NOT see every status: it MUST NOT assume that it observes each step. A controller MUST only produce the moves in this table (a move to the same status is
always allowed). Each row lists where a job can go from its status in one step.

| From | To |
|---|---|
| `QUEUED` | `PLANNING`, `NEEDS_HUMAN`, `RUNNING`, `FAILED`, `CANCELLED`, `UNKNOWN` |
| `PLANNING` | `NEEDS_HUMAN`, `RUNNING`, `FAILED`, `CANCELLED`, `UNKNOWN` |
| `NEEDS_HUMAN` | `RUNNING`, `BLOCKED`, `SUCCEEDED`, `FAILED`, `CANCELLED`, `UNKNOWN` |
| `RUNNING` | `NEEDS_HUMAN`, `BLOCKED`, `SUCCEEDED`, `FAILED`, `CANCELLED`, `UNKNOWN` |
| `BLOCKED` | `RUNNING`, `NEEDS_HUMAN`, `SUCCEEDED`, `FAILED`, `CANCELLED`, `UNKNOWN` |
| `UNKNOWN` | `PLANNING`, `NEEDS_HUMAN`, `RUNNING`, `BLOCKED`, `SUCCEEDED`, `FAILED`, `CANCELLED` |
| `SUCCEEDED`, `FAILED`, `CANCELLED` | (none; see S3) |

A job never goes back to `QUEUED`, and never from `RUNNING` back to `PLANNING`.

### 8.4 `UNKNOWN`

- **U1.** `UNKNOWN` means "the controller cannot say". It is not a failure and not a success, and it is not final.
- **U2.** A client MUST NOT treat `UNKNOWN` as success, MUST NOT treat it as failure, and MUST NOT cancel or resubmit because of it.
- **U3.** A client SHOULD read again after a few seconds, then every 30 seconds, and SHOULD alert a person if the status is still `UNKNOWN` after several minutes.
- **U4.** A controller reports `UNKNOWN` when a task is reconciling or diverged, when a task or request is in a state it does not map, when no task of a confirmed plan can be read, and when its own records for
  the job cannot be read. It never reports `SUCCEEDED` unless every task is accepted.

### 8.5 A status the client does not know

- **U5.** A later additive change may add a status (section 14). A client that reads a `status` it does not know MUST treat it as `UNKNOWN`: not success, not failure, not final. It SHOULD keep polling and
  SHOULD alert a person.

### 8.6 One example of each status

The job read, then the result, for each status. (The ids are the same in every example so that the differences stand out.)

**`QUEUED`**

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "nightly-docs-2026-10-20",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-0123456789abcdef",
    "needs": [],
    "plan_id": null,
    "reason": "The job is waiting to be planned.",
    "request_id": "rq-0123456789abcdef",
    "risk": "LOW",
    "status": "QUEUED",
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

**`PLANNING`** is in section 7.1.

**`NEEDS_HUMAN`**: the plan wrote outside the template, so it was not confirmed and nothing was started. `needs` says why and what to do.

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "nightly-docs-2026-10-20",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-0123456789abcdef",
    "needs": [
      "The task step-0 would change 'src/**', which is outside what template pt-0123456789abcdef allows ('docs/**'). Nothing was started. Ask for work inside those paths, or ask a person with approve on example-project to confirm a template that allows it."
    ],
    "plan_id": "wp-0123456789abcdef",
    "reason": "The plan did not pass the plan template, so it waits for a person with approve on the project to confirm or discard it.",
    "request_id": "rq-0123456789abcdef",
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

**`RUNNING`** is in section 7.1.

**`BLOCKED`**

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "nightly-docs-2026-10-20",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-0123456789abcdef",
    "needs": [],
    "plan_id": "wp-0123456789abcdef",
    "reason": "Stopped making progress",
    "request_id": "rq-0123456789abcdef",
    "risk": "LOW",
    "status": "BLOCKED",
    "target": {
      "id": "example-project",
      "kind": "repository"
    },
    "tasks": [
      {
        "state": "STALLED",
        "task_id": "task-0123456789abcdef-step-0",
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

**`UNKNOWN`**

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "nightly-docs-2026-10-20",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-0123456789abcdef",
    "needs": [],
    "plan_id": "wp-0123456789abcdef",
    "reason": "A task is in a state that is not settled (RECONCILE_PENDING), so the job is not reported as anything else. The controller keeps trying to reconcile it; check again shortly.",
    "request_id": "rq-0123456789abcdef",
    "risk": "LOW",
    "status": "UNKNOWN",
    "target": {
      "id": "example-project",
      "kind": "repository"
    },
    "tasks": [
      {
        "state": "RECONCILE_PENDING",
        "task_id": "task-0123456789abcdef-step-0",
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

**`SUCCEEDED`**

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "nightly-docs-2026-10-20",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-0123456789abcdef",
    "needs": [],
    "plan_id": "wp-0123456789abcdef",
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
        "task_id": "task-0123456789abcdef-step-0",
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

**`FAILED`**

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "nightly-docs-2026-10-20",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-0123456789abcdef",
    "needs": [],
    "plan_id": "wp-0123456789abcdef",
    "reason": "1 of 1 task(s) failed the controller's checks.",
    "request_id": "rq-0123456789abcdef",
    "risk": "LOW",
    "status": "FAILED",
    "target": {
      "id": "example-project",
      "kind": "repository"
    },
    "tasks": [
      {
        "state": "FAILED",
        "task_id": "task-0123456789abcdef-step-0",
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

**`CANCELLED`**: one task was stopped and its work is kept.

```json
{
  "contract_version": "1",
  "job": {
    "correlation_id": "nightly-docs-2026-10-20",
    "created_at": "2026-10-20T09:00:00+00:00",
    "document_ids": [],
    "job_id": "job-0123456789abcdef",
    "needs": [],
    "plan_id": "wp-0123456789abcdef",
    "reason": "1 of 1 task(s) were canceled; the work of the others is kept.",
    "request_id": "rq-0123456789abcdef",
    "risk": "LOW",
    "status": "CANCELLED",
    "target": {
      "id": "example-project",
      "kind": "repository"
    },
    "tasks": [
      {
        "state": "CANCELED",
        "task_id": "task-0123456789abcdef-step-0",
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

## 9. The result packet

`GET /api/v1/external-jobs/{job_id}/result` returns one object that validates against `schemas/job-result-v1.schema.json`. It is built only from the controller's records (the request, the plan, the task and attempt
rows, the verification records and the job's events), never from what a worker or agent claimed.

| Field | Type | Rule |
|---|---|---|
| `schema_version`, `contract_version` | string | `"1.0"` and `"1"`. |
| `job_id` | string | The job. |
| `correlation_id` | string or `null` | The client's reference. |
| `status` | string | The same status the job read gives at that moment. |
| `final` | boolean | Section 8.2. `false` means the packet is partial. |
| `summary` | string, at most 2,000 characters | The reason, the sentences in `needs` if any, the number of changed files and how many of the controller's checks passed. Plain text for display. |
| `files_changed` | array of `{path, change}`, at most 500 | The paths in the controller's verification record of each task's latest verified candidate. `change` is `ADDED`, `MODIFIED`, `DELETED` or `RENAMED` when the controller computed it from git (`git diff --name-status` between the task's base and its candidate), and `CHANGED` when it could not: `CHANGED` stays valid and means "changed, kind not known". A renamed file is `RENAMED` at its new path and its old path is `DELETED`. Errata 1 (before it, every `change` was `CHANGED`). |
| `files_truncated` | boolean | `true` if more than 500 paths changed and the list is cut short. |
| `checks` | array of `{name, outcome}`, at most 200 | The controller's own checks, `PASSED` or `FAILED`. For a task with no verified candidate yet, one entry `The controller's checks for task ...` that is `NOT_RUN` (the task has not reached verification) or `UNKNOWN`. Never a worker's claim. |
| `decisions` | array of `{kind, by, at, words}`, at most 50 | `CONFIRMED_BY_TEMPLATE` (by the controller), `HELD_FOR_PERSON` (by the controller, with the sentences), `PERSON_APPROVED` (a person approved a change), `CANCEL_REQUESTED` (by the client's principal). The `kind` set is open. |
| `risks` | array of strings, at most 50 | The plan's notes and any task that is blocked, stalled, policy-blocked or failed. |
| `artifacts` | array of objects, at most 600 | Every artifact has `kind`, `ref` and `sha256`. `commit` (`ref` is the git commit id; `sha256` is `null`, because a commit is identified by its id: the bytes a client verifies are the `file` artifacts), `document` (`ref` is the document id; `sha256` is the digest the controller recorded at upload), and, errata 1, `file` (section 9.1: a file the job produced, with `commit`, `task_id`, `size`, `type` and, for a regular file, `fetch`). `log` is reserved. |
| `started_at`, `completed_at` | string or `null` | Errata 1. The same values as `job.started_at` and `job.completed_at` in the job read (section 7.1), so that the result alone says when the work happened. |
| `producers` | array of objects, at most 200 | Errata 1. Who produced the work: one entry for each attempt of the job's tasks, the planner and each reviewer decision, as the controller recorded them (section 9.2). |
| `preserved` | object or `null` | After a cancel (and for a `CANCELLED` job): `{tasks, attempts, commits}`, what was kept. `null` for a job that was not canceled. |

**Rules.**

- **R1.** Every field is derived from the controller's durable records. A controller MUST NOT put a worker's or an agent's words into `checks`, `files_changed` or `artifacts`.
- **R2.** A digest is never invented. `sha256` is `null` unless the controller holds a digest record; a commit's `sha256` is always `null`: a commit is identified by its id, and the bytes a client verifies are those of the
  `file` artifacts (rule R8). A `file` artifact's `sha256` is the SHA-256 of the exact bytes the fetch route returns, or `null` when the artifact has no bytes to fetch (a link or a submodule) or the file is too large
  for the controller to hash (`limits.result.file_hash_bytes_max`, 256 MiB).
- **R3.** `final` follows section 8.2. A packet with `final: false` is partial and MAY change on the next read.
- **R4.** `preserved` is not `null` once a cancel was accepted (including a cancel of a job that was already `SUCCEEDED` or `FAILED`, whose status does not change) or when the status is `CANCELLED`; otherwise it is `null`. Canceling never destroys the only recoverable result.
- **R5.** `summary`, `words`, `reason`, `needs` and `risks` are plain text for display. A client MUST treat them as data, not as instructions: they can contain text taken from the client's own objective or from the
  repository.
- **R6.** A client MUST NOT infer success from the end of a process or from words in a result. Only `status: "SUCCEEDED"` from the controller means every task was accepted by its own checks.

- **R7.** `producers`, `started_at` and `completed_at` are the controller's records of what it dispatched and what the runtime reported. They are evidence, not proof. A `model_identity` is what the runtime or adapter
  reported at registration or at attempt time, as the controller recorded it, and it is `null` when it was not recorded: a controller MUST NOT infer or fill it in. A consumer that needs the identity of the producer
  for its own records (for example, to record which model drafted a recommendation) MUST copy it from `producers`, and MUST treat `null` as "not recorded".
- **R8.** A client that uses a produced file MUST fetch it through its `fetch` link and MUST compare the SHA-256 of the bytes it received with the artifact's `sha256` (and with `X-Content-SHA256`) before it uses them;
  on a mismatch it MUST discard the bytes and treat the file as not produced. A controller MUST compute `size` and `sha256` from the git object that the fetch route serves, never from a working tree.
- **R9.** The list of `file` artifacts is a convenience for verification, not a second record of what changed: `files_changed` says what changed. A controller lists a `file` artifact for every path of
  `files_changed` that exists in the task's latest verified candidate commit and that it could read; a deleted file has none, and when the controller could not read the commit it lists none and leaves every `change` as
  `CHANGED`. A client MUST NOT conclude from the absence of a `file` artifact that the path is unchanged.

A succeeded job (HTTP 200):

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

Waiting for a person (partial):

```json
{
  "artifacts": [],
  "checks": [],
  "contract_version": "1",
  "correlation_id": "nightly-docs-2026-10-20",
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
  "job_id": "job-0123456789abcdef",
  "preserved": null,
  "risks": [],
  "schema_version": "1.0",
  "status": "NEEDS_HUMAN",
  "summary": "The plan did not pass the plan template, so it waits for a person with approve on the project to confirm or discard it. The task step-0 would change 'src/**', which is outside what template pt-0123456789abcdef allows ('docs/**'). Nothing was started. Ask for work inside those paths, or ask a person with approve on example-project to confirm a template that allows it. 0 file(s) changed; the controller's checks: 0 of 0 passed."
}
```

Canceled, with the work that was kept:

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
  "job_id": "job-0123456789abcdef",
  "preserved": {
    "attempts": [
      "attempt-0123456789abcdef0123"
    ],
    "commits": [
      "9f2b7c41d8e05a63b1c4f7a29d0e6b83a5c14f70"
    ],
    "tasks": [
      "task-0123456789abcdef-step-0"
    ]
  },
  "risks": [],
  "schema_version": "1.0",
  "status": "CANCELLED",
  "summary": "1 of 1 task(s) were canceled; the work of the others is kept. 2 file(s) changed; the controller's checks: 1 of 1 passed."
}
```

Unknown (partial):

```json
{
  "artifacts": [],
  "checks": [
    {
      "name": "The controller's checks for task task-0123456789abcdef-step-0",
      "outcome": "UNKNOWN"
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
  "files_changed": [],
  "files_truncated": false,
  "final": false,
  "job_id": "job-0123456789abcdef",
  "preserved": null,
  "risks": [],
  "schema_version": "1.0",
  "status": "UNKNOWN",
  "summary": "A task is in a state that is not settled (RECONCILE_PENDING), so the job is not reported as anything else. The controller keeps trying to reconcile it; check again shortly. 0 file(s) changed; the controller's checks: 0 of 1 passed."
}
```

A job that is running, with an attached document (partial):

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
      "name": "The controller's checks for task task-0123456789abcdef-step-0",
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
  "job_id": "job-0123456789abcdef",
  "preserved": null,
  "risks": [],
  "schema_version": "1.0",
  "status": "RUNNING",
  "summary": "The job is being worked on. 0 file(s) changed; the controller's checks: 0 of 1 passed."
}
```

### 9.1 Files the job produced (errata 1)

Each `file` artifact describes one path of one task's latest verified candidate commit:

| Field | Type | Meaning |
|---|---|---|
| `kind` | `"file"` | |
| `ref` | string | The path, relative to the repository root, exactly as git stores it. |
| `commit` | string | The candidate commit the file is read from (40 or 64 hex characters). It is a commit of the job's own task; it is not a branch name and it never moves. |
| `task_id` | string | The task whose candidate it is. |
| `size` | integer or `null` | The size in bytes of the git object (for a link, the length of its target text). `null` for a submodule. |
| `sha256` | string or `null` | The SHA-256 of the exact bytes the fetch route returns; `null` for a link, a submodule, or a file too large to hash (rule R2). |
| `type` | string | `file` (a regular file), `symlink` (a symbolic link) or `submodule` (a submodule entry). |
| `fetch` | string, optional | The relative URL of the fetch route (section 7.3) for this file. Present only for a `file` whose `sha256` is set. A link and a submodule never have one: the consumer can see that the entry exists but is not given its content. |

There are two size limits (both in `limits.result` of the index). A file over **10 MiB** (`file_fetch_bytes_max`) is listed with its `size` and `sha256` (so that a client can check a copy it obtained from the repository by other means) and has a `fetch` link, but the fetch refuses it with `413`. A file over **256 MiB** (`file_hash_bytes_max`) is listed with its `size`, `sha256: null` and no `fetch` link, and a fetch of that pair made by hand is also `413 too_large`, with plain words saying it is too large to hash.

**When the list can change.** `file` artifacts are built from each task's **latest verified attempt**. They can appear while the job is not yet final (a task that has been verified lists its files before the others finish), and they can change until the result says `final: true`: a later attempt replaces an earlier one, and the commit of an earlier attempt is no longer served. A consumer that records produced artifacts SHOULD fetch them only from a final result.

A succeeded job that produced files and says who produced them (HTTP 200):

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
    },
    {
      "commit": "0123456789abcdef0123456789abcdef01234567",
      "fetch": "/api/v1/external-jobs/job-0123456789abcdef/files?commit=0123456789abcdef0123456789abcdef01234567&path=docs/guide.md",
      "kind": "file",
      "ref": "docs/guide.md",
      "sha256": "1a87b47fb83ed969d4b93c4b21e6643ddef0bf07d649e60a43eb7795933f9e45",
      "size": 25,
      "task_id": "task-0123456789abcdef-step-0",
      "type": "file"
    },
    {
      "commit": "0123456789abcdef0123456789abcdef01234567",
      "kind": "file",
      "ref": "docs/latest.md",
      "sha256": null,
      "size": 8,
      "task_id": "task-0123456789abcdef-step-0",
      "type": "symlink"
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
      "change": "ADDED",
      "path": "docs/new-guide.md"
    },
    {
      "change": "MODIFIED",
      "path": "docs/guide.md"
    },
    {
      "change": "DELETED",
      "path": "docs/old.md"
    },
    {
      "change": "ADDED",
      "path": "docs/latest.md"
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
      "model_identity": "example-model-2",
      "outcome": "PASS",
      "provider": "example-provider",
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
  "summary": "All 1 task(s) were accepted by the controller. 4 file(s) changed; the controller's checks: 1 of 1 passed."
}
```

How a client uses it (rules R8, F1 to F5):

1. Read the result. For each `file` artifact that has a `fetch` link, build the request from the controller's own address and the link, with the same bearer token.
2. Send `GET`. Expect `200`. Compute the SHA-256 of the body.
3. Accept the file only if that digest equals the artifact's `sha256` and the response's `X-Content-SHA256`; otherwise discard the bytes.

```text
GET /api/v1/external-jobs/job-0123456789abcdef/files?commit=0123456789abcdef0123456789abcdef01234567&path=docs/new-guide.md HTTP/1.1
Authorization: Bearer TOKEN

HTTP/1.1 200 OK
Content-Type: application/octet-stream
Content-Length: 34
X-Content-SHA256: 30de34d7d4736a7d267bbfa20dd78259f47e13a1e03ce08d6227bd923bbef0d2
Cache-Control: no-store

# New guide
A file the job added.
```

### 9.2 Who produced the work (errata 1)

Each entry of `producers` is a record of one thing that produced or judged the work. Every field is always present; a value that was not recorded is `null` (rule R7).

| Field | Type | Meaning |
|---|---|---|
| `task_id`, `attempt_id`, `attempt_number` | string, string, integer, or `null` | The task and the attempt the entry is about. `null` for the planner's entry. A reviewer's entry names the attempt it reviewed and has no `attempt_number`. |
| `role` | string | `implementation` or `documentation` (an attempt, by the role its plan node recorded), `review` (a reviewer's decision) or `planning` (the planner). Work the plan recorded under any other role (for example tests or refactoring) is `implementation`. |
| `worker_id` | string or `null` | The controller's own id for the worker that ran the attempt. |
| `runtime_kind` | string or `null` | The kind of runtime (the controller's adapter kind) that ran the attempt, or, for a reviewer, the adapter that was used. |
| `model_identity` | string or `null` | The identity the runtime reported and the controller recorded: for an attempt, the worker's model; for the planner, the plan's planner identity; for a reviewer, the served model it recorded. `null` when it was not recorded, and for a review that used no model. |
| `provider` | string or `null` | A reviewer's provider, as recorded. `null` for an attempt. |
| `runtime_version` | string or `null` | The runtime's version, only when a controller record has it. |
| `machine_id` | string or `null` | The machine the attempt ran on, when known. |
| `started_at`, `completed_at` | string or `null` | The attempt record's own times. `null` when not set. A reviewer's `completed_at` is when the decision was recorded. |
| `outcome` | string or `null` | The attempt's status as the controller recorded it (an open set: display it, do not branch on it), a reviewer's decision (`PASS`, `REWORK` or `ESCALATE`), or the plan's status. |

The entries are in this order: the planner, then the attempts by task and attempt number, then the review decisions in the order they were recorded. A job that has not started has only the planner entry, or none.
The values are data: the contract names no model, vendor or runtime; the examples use `example-model-1` and `example-runtime`.

## 10. Errors

There are two shapes.

**Shape 1, a refusal.** A request the controller refuses before running it: an HTTP error status and a body of exactly three fields.

```json
{
  "error": "<code>",
  "message": "<plain words: what failed, why it matters, what to do next>",
  "schema_version": "1.0"
}
```

**Shape 2, an intent answer that failed.** A request that was accepted and then refused or failed while running: HTTP 422 and the intent answer with `outcome: "FAILED"` and `error: {type, message}`. For every
`error.type` except `InternalError`, **nothing was created.**

```json
{
  "error": {"message": "<plain words>", "type": "<JobRefused | DocumentRefused | ConductorError | InternalError>"},
  "idempotent_replay": false,
  "intent_id": "intent-...",
  "intent_type": "job.submit",
  "outcome": "FAILED",
  "schema_version": "1.0",
  "target": "new"
}
```

Every message says what failed, why it matters and what to do next, in plain words. A client MUST NOT parse a message (it can change); it MUST use the HTTP status and the `error` code. For shape 2, `error.type`
is a name for people and logs: `JobRefused` is the template, the objective or the job itself being refused; `DocumentRefused` is a document that cannot be attached; `ConductorError` is any other plain refusal by the controller
(for example, it is already preparing as many plans as it may); in all three the message says "nothing was started" and the cause. `InternalError` means the controller could not finish the request and cannot say for
certain what it did. A client MUST treat an unknown `error.type` like `InternalError`.

### 10.1 Error table

| HTTP | `error` code | Shape | When | Retry? | What the client does |
|---|---|---|---|---|---|
| 400 | `invalid_intent` | 1 | The envelope or a parameter is not valid: a missing or extra field, a wrong value, an unsupported `contract_version` on an intent, an `issued_at` in the future, a lifetime over 10 minutes, an unknown intent type, a wrong `Content-Type`, an empty or unsupported upload, an objective that looks like a secret, a `callback_url` that is not an absolute address (section 14.2). | No | Fix the request. Nothing was done and the idempotency key is not used up. |
| 400 | `invalid_request` | 1 | A request that is not a valid read: an option other than `contract_version` (or, on the file fetch, `commit` and `path`), an option given twice, a body on a GET, a file fetch that names no `commit` or no `path`. | No | Fix the request. |
| 400 | `unsupported_contract_version` | 1 | A read named a `contract_version` the controller does not support. | No | Call the contract read; use a supported version or stop. |
| 401 | `unauthenticated` | 1 | No token, or a token that is wrong, expired or revoked. | No | Obtain a valid token. A client MUST NOT keep retrying a refused token. |
| 403 | `forbidden` | 1 | The token lacks the scope of the route (`job:submit` for writes and uploads, `read` for reads), is a person's, or the right is missing (an upload without a template in force). | No | Ask the administrator for the right scope; ask a person to confirm a template. |
| 404 | `not_found` | 1 | A read of a job that is not the caller's or does not exist; a path that is not a route; a file fetch for a (commit, path) pair that is not among the job's `file` artifacts (section 7.3, rules F1 and F2). | No | Check the id, and use the `fetch` link of the result. Do not conclude that the job or the path exists or not. |
| 408 | `request_timeout` | 1 | The request body was not received in time; nothing was done. | Yes | Resend the same envelope (section 11). |
| 409 | `conflict` | 1 | The idempotency key was used by a different request, or the earlier attempt with this key is still running or was interrupted. | No | Section 11, rules I5 and I6. |
| 410 | `expired` | 1 | The intent's `expires_at` passed before the controller handled it, and no earlier attempt with this key was stored. | Yes, rebuilt | Build a fresh envelope (new `issued_at` and `expires_at`) with the same key and the same params. |
| 412 | `precondition_failed` | 1 | A `precondition_digest` was sent and is not the current one. Job intents need none. | No | Leave `precondition_digest` out. |
| 413 | `too_large` | 1 | The body (over 16 KiB for an intent) or an uploaded file (over 10 MB) is over the limit; or a file fetch for a produced file over 10 MiB (section 7.3). | No | Shorten or split it; for a produced file, read it from the repository. |
| 422 | `JobRefused` | 2 | The template, the objective, the risk, a document with findings, or the job itself was refused (an unknown or revoked or expired template, a risk above the ceiling, another principal's template, a job that is not yours, a `callback_url` that this principal's callbacks do not allow: rule K13). | No | Read the message; fix the cause; submit again with a **new** key (section 11, rule I7). |
| 422 | `DocumentRefused` | 2 | A document cannot be attached: someone else's, already attached, removed, older than 24 hours, over the per-job limits, or not an accepted type. | No | Upload again; submit again with a new key. |
| 422 | `ConductorError` | 2 | Any other plain refusal by the controller, for example it is already preparing as many plans as it may, or the job could not be recorded. Nothing was created. | Later, with a new key | Wait as the message says; submit again with a new key (rule I7). |
| 422 | `InternalError` | 2 | The controller could not finish the request, and cannot say for certain whether a job was created (also any `error.type` a client does not know). | Not blindly | Section 11, rule I7a. |
| 429 | `rate_limited` | 1 | More than 30 writes a minute for the token, or too many uploads. | Yes, after waiting | Wait for `Retry-After` seconds, then resend the same envelope. |
| 500 | `internal_error` | 1 | The controller could not handle the request and did not report anything as done; on a file fetch, it could not read the file or the bytes no longer match the listed digest, and sent nothing. | Yes | The outcome of an intent is unknown: resend the same envelope (section 11). A read can simply be repeated. |
| 503 | `unavailable` | 1 | The controller cannot serve the request now, or is serving as many requests as it may. The `message` MAY be absent in the second case. | Yes | Resend the same envelope, with backoff; honor `Retry-After` if it is present. |

HTTP 200 is `outcome: "SUCCEEDED"` (also for an idempotent replay, with `idempotent_replay: true`).

### 10.2 Which error comes first

A request is judged in this order, and the first problem found is the one reported. A client that fixes the first problem may then meet the next.

1. Host (`400 invalid_intent`) and origin (`403`), then the credential (`401` for a missing or refused token).
2. For a write: a token that holds only `read` is refused `403` before the body is read; then the framing and the content type (`400`), the size (`413`), and the body is read (`408` if it does not arrive).
3. The envelope (`400 invalid_intent`): fields, types, key, times, size of the parameters.
4. The scope of the intent type (`403`).
5. The parameters of the intent type, with `contract_version` first (`400 invalid_intent`).
6. The idempotency key: a stored identical request is **replayed** (even after its `expires_at`); a stored different one is `409`.
7. Expiry (`410`), then the work itself, whose refusals are `422`.

For a read: credential (`401`), scope (`403`), the options (`400 invalid_request`), the version (`400 unsupported_contract_version`), then the job (`404`).

### 10.3 Examples

A parameter that is not valid (HTTP 400):

```json
{
  "error": "invalid_intent",
  "message": "params.risk must be one of: LOW, MEDIUM, HIGH, CRITICAL.",
  "schema_version": "1.0"
}
```

A template refusal (HTTP 422): the sentences say which bound failed.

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

An idempotency conflict (HTTP 409): the same key with a different request.

```json
{
  "error": "conflict",
  "message": "This idempotency key was already used by a different request. Use a new key for a new request, or resend the original request unchanged to get its stored result.",
  "schema_version": "1.0"
}
```

Not signed in (HTTP 401), and a token without the scope (HTTP 403):

```json
{
  "error": "unauthenticated",
  "message": "A valid access token is required (Authorization: Bearer <token>). The token may be wrong, expired, or revoked.",
  "schema_version": "1.0"
}
```

```json
{
  "error": "forbidden",
  "message": "Your credentials do not include the 'job:submit' scope that job.submit needs. Ask an administrator for a token with that scope.",
  "schema_version": "1.0"
}
```

An expired intent (HTTP 410), and a body that is too large (HTTP 413):

```json
{
  "error": "expired",
  "message": "This request expired before the controller handled it, so nothing was done. Create a fresh request (an intent is valid for at most 10 minutes).",
  "schema_version": "1.0"
}
```

```json
{
  "error": "too_large",
  "message": "The request is 20000 bytes, more than the 16384 bytes this entry accepts, so nothing was done. Shorten the text and try again.",
  "schema_version": "1.0"
}
```

## 11. Idempotency, retries, timeouts and recovery

**The idempotency key is the job's identity for retries.** The controller stores each intent per principal under its `idempotency_key`, together with a digest of `intent_type`, `target`, `params` and
`precondition_digest`. `issued_at` and `expires_at` are not part of the digest. Object keys are compared irrespective of order.

**Rules for the key.**

- **I1.** A client MUST send an `idempotency_key` with every intent, and MUST derive it from its own unit of work (for example `nightly-docs-2026-10-20`), not from a clock or a random value drawn again on each
  attempt.
- **I2.** A client MUST record the key and the exact `params` durably **before** the first attempt to send, so that a client that crashes can retry the same intent after it restarts.
- **I3.** A retry MUST carry the same `intent_type`, `target`, `params` (and `precondition_digest`) as the first attempt, including whether `contract_version` is named and the `callback_url`, if any. A retry SHOULD carry a fresh `issued_at` and
  `expires_at`.
- **I4.** The same key and the same request gives the stored answer and the same `job_id` (`idempotent_replay: true`). No second job or request is created. This holds even after the original envelope's
  `expires_at` has passed, and also for a stored refusal.
- **I5.** The same key with a different request is `409 conflict` and nothing changes. A client MUST NOT retry it with the same body; it MUST either resend the original request or use a new key for a new request.
- **I6.** A `409 conflict` for a request that is identical to the first means that the earlier attempt is still running or was interrupted before it finished. The client MUST NOT assume that no job exists: it
  SHOULD wait and resend the same envelope; if the conflict continues, it SHOULD alert an operator, who can find a job by its `correlation_id`. If the client submits again with a new key, it accepts the risk of
  a duplicate job.
- **I7.** After a `422` whose `error.type` is not `InternalError`, the key is spent: resending the same request gives the same stored refusal (`idempotent_replay: true`), and nothing was created. The client MUST fix the
  cause and submit with a **new** key. A new key means a new job.
- **I7a.** After a `422` with `error.type` `InternalError` (or a type the client does not know), the client cannot be sure that no job was created. It MUST NOT resubmit blindly with a new key; it SHOULD alert an
  operator, who can look for a job with the request's `correlation_id`. If the client decides to submit again, it accepts the risk of a duplicate job.
- **I8.** `correlation_id` is only the client's reference. Two jobs with the same `correlation_id` are two jobs.
- **I9.** Reads are safe and idempotent. A client MAY repeat any read at any time.
- **I10.** `job.cancel` is idempotent in the same way: it has its own key per cancel, and canceling a job again changes nothing (`already_cancelled: true`).
- **I11.** (Errata 1.) A controller keeps every idempotency key and its stored answer for at least as long as it keeps the job record. In this implementation both are kept in append-only tables that no retention task
  deletes: the database refuses to delete or change a row of them, and no routine of the controller tries to. A replay is answered from the stored answer even after the envelope's `expires_at` has passed and
  after the template has expired. A restore from an older backup removes both together, and the job then reads `not_found` (rule C2). A client may therefore rely on resending the same envelope, for as long
  as the job exists, to learn the answer it did not receive (rules O1 to O3); it does not need a retry window of its own.

**When the outcome is not known** (a timeout, a dropped connection, a `500`, a `503`):

- **O1.** A client MUST NOT submit with a new key while the outcome is unknown: never resubmit with a new key while the outcome is unknown. It MUST resend the **same** envelope (same key, same params).
- **O2.** If the original never arrived, it runs now; if it did arrive, the client gets its stored answer.
- **O3.** If the original never arrived and its `expires_at` has passed, the answer is `410 expired`: the client MUST build a fresh envelope (new `issued_at` and `expires_at`) with the **same** key and params,
  and it runs.
- **O4.** A client SHOULD retry with exponential backoff and jitter, starting at one second and doubling to at most 60 seconds, and SHOULD stop after a bounded number of attempts and alert a person. A client MUST
  honor `Retry-After` on `429`.

**Polling.**

- **P1.** Poll the job read (or the result read). Polling is always available and remains the authority; a callback, when used, only signals that a read is worth doing now (addendum 1, section 14.2).
- **P2.** A reasonable pattern: every 5 seconds while the status is `QUEUED`, `PLANNING` or `RUNNING` for the first minute, then every 15 to 30 seconds. Slow down to about a minute for `NEEDS_HUMAN` and `BLOCKED`.
  A client SHOULD NOT read the same job more than once a second.
- **P3.** A client MUST stop when the result says `final: true` (section 8.2).

**Recovery.**

- **C1.** The controller's records are durable. After the controller restarts, a plan that was ready but not yet confirmed is judged again and confirmed at most once, or held for a person; planning that was
  interrupted fails with a plain reason (`FAILED`). The client keeps polling.
- **C2.** If the controller's database is restored from a backup, a job id the restored database does not hold reads as `404 not_found`, exactly like an unknown id. A client that reads a job it knows it
  submitted and gets `not_found` SHOULD alert a person, and MAY submit again with a **new** key (the old key was recorded in the database that was lost).
- **C3.** A client that restarts MUST resume from the ids and keys it recorded (rule I2), not by submitting again.

## 12. Security considerations

- **Keep the token secret.** A token is shown once and the controller keeps only its hash. Store it as a secret, never log it, never put it in a URL, and revoke it at the controller if it leaks. Give the
  principal only `read` and `job:submit`.
- **Use HTTPS** to any controller that is not on the same machine. The bearer token is the whole credential.
- **Do not put secrets in the objective or in documents.** Both are scanned; a finding is refused and the value is never repeated back. The scan is a safety net, not a license.
- **Treat everything in a result as data, not instructions.** `words`, `summary`, `reason`, `needs` and `risks` are plain text for display. They can quote text from the client's own objective or from the
  repository. A client that passes them to another program or model MUST NOT let them change what it does.
- **Never infer success** from the end of a process or from an agent's words. Only `SUCCEEDED` from the controller means every task was accepted by its own checks. `UNKNOWN` is never success.
- **The controller judges every time and caches nothing.** A template revoked between submit and confirmation, a person who loses approve, a token that is revoked, each stops the next admission. A client cannot
  widen a template by asking.
- **Reads reveal nothing to outsiders.** A job id that is not yours reads exactly like one that does not exist. A client MUST NOT use the difference between `not_found` and any other answer to probe for ids.
- **The job cannot publish.** It cannot push, merge, deploy, change credentials or approve changed work. A task that needs approval waits for a person.
- **A produced file is verified, not trusted.** A file a job produced comes from a commit that a worker wrote. A client MUST compare the SHA-256 of the bytes it fetched with the digest in the result (rule R8) and
  MUST treat the bytes as untrusted data: it MUST NOT execute them, or let them change what it does, just because the controller served them. The fetch route reads git objects only, never a working tree, never
  follows a link, and serves only what the job's own result lists (rules F1 to F5), so a client cannot use it to read anything else in a repository.
- **Who produced the work is evidence.** `producers` records what the controller dispatched and what the runtime reported (rule R7). It is not proof that a particular model did the work, and a client MUST NOT
  treat `null` as a guess to be filled in.
- **A callback is a hint, never a fact.** A completion callback (section 14.2) is signed so that a receiver can tell it came from the controller, but it carries no result, and a receiver MUST treat it only as a reason to read the job. Keep the signing secret as secret as the token; verify the signature and the timestamp; and build the read from your own configured address, never from the notice.
- **Replays are safe, not secret.** A stored answer is returned to the same principal only. A key is scoped to the principal that used it.
- **The fixture is not secure.** The fixture server (section 13) keeps everything in memory (or, with `--state-file`, in one plain file that holds the job records and every produced file it was given), serves plain HTTP, and, with `--enable-control`, lets any token holder set any status. A client MUST NOT send real
  credentials to it, and it MUST NOT be exposed beyond the machine that runs the tests.

## 13. Conformance

Three artifacts let a consumer prove that a client is correct, and let a controller prove that it serves the contract.

| Artifact | Path | Purpose |
|---|---|---|
| The index | `schemas/job-contract-v1.json` | Routes, intents and their parameters, statuses, allowed moves, errors and limits, in one machine-readable list. |
| The fixture server | `tests/fixtures/job_contract_server.py` | Behaves like a controller on the wire; reaches any status on request. For client tests. |
| The contract suite | `tests/job_contract_suite.py` | The same tests, run against the fixture and against the real service. |
| The reference verifier | `tests/fixtures/job_callback_verify.py` | A receiver's check of a completion callback (addendum 1): `verify(headers, body, secrets, now)` and a small command line. Standard library only; a receiver may copy it. |

### 13.1 The fixture server

A single Python 3.12+ file that uses only the standard library. It keeps all state in memory, or, when you give it `--state-file`, in one JSON file that survives a restart (section 13.3); it writes no other file and never touches a database. It listens only on the host it is given (default `127.0.0.1`).

```bash
TOKEN=example-token-0123456789
python3 tests/fixtures/job_contract_server.py --host 127.0.0.1 --port 0 \
  --token "$TOKEN" --template pt-0123456789abcdef --enable-control
```

Every token must be at least 8 characters and different from the others (the fixture refuses to start otherwise); there is no default.

It prints one line of JSON when it is ready, and then serves until it is stopped:

```json
{"base_url": "http://127.0.0.1:41873", "control": true, "fixture": "job-contract-v1", "host": "127.0.0.1", "port": 41873, "ready": true}
```

| Option | Meaning |
|---|---|
| `--host`, `--port` | Address to listen on. `--port 0` picks a free port (read it from the ready line). |
| `--token VALUE` | A bearer token with the scopes `read` and `job:submit`. Repeatable; the first is the principal that owns the templates. Each token is at least 8 characters and different from the others. **There is no default token**: at least one `--token` or `--token-file` is required. |
| `--token-file PATH` | A file with one such token per line. |
| `--read-only-token VALUE`, `--submit-only-token VALUE` | Tokens that hold one scope each, for testing a client's handling of `403`. |
| `--template ID[:CEILING]` | A plan template that the first principal may submit under; `CEILING` is the highest risk (default `MEDIUM`). Repeatable. A template can also be registered through the control path. |
| `--script PATH` | A JSON file that maps the start of an objective to a sequence of statuses (below). |
| `--enable-control` | Serve the test-only control paths (below), including the faults. Off by default. |
| `--state-file PATH` | Keep all state in this file so that a stopped and restarted fixture answers exactly as before (section 13.3). Errata 1. |
| `--fault SPEC` | Start with a fault (section 13.3). Needs `--enable-control`. Repeatable. Errata 1. |
| `--schemas-dir PATH` | Where the index and the two schemas are (default: `schemas/` of this repository). |
| `--callback-secret HEX` | Addendum 1. Turns the completion callback on for the first principal: every delivery is signed with this fixed secret (64 lower-case hex characters). Without it the fixture still advertises the feature and refuses a `callback_url`, as a controller does for a principal with no registration. |
| `--callback-second-secret HEX` | A second secret in force, as during a rotation: each delivery then carries two signatures, the first secret's first. |
| `--callback-host HOST` | A host the `callback_url` may name (repeatable; default `127.0.0.1`, `localhost` and `::1`). |
| `--callback-plain-http` | Allows a plain `http` `callback_url` (a receiver on this machine in a test). Off by default, as in a controller. |
| `--callback-retry-seconds N` | Seconds between the four attempts of a delivery (default 1; a controller waits 10, 60 and 300). |

**What it does exactly as the contract says.** Routes, status codes, error bodies, the idempotency rules (the same key and the same request is the same job; the same key and a different request is `409`), the access
rule (another token gets `not_found`, indistinguishable from an unknown id), version negotiation, document upload and attach, cancel in each stage, and results that validate against `job-result-v1` and job
reads that validate against `job-status-v1` (the fixture checks its own answers against the schemas before it sends them). **What it does not do:** plan, run a worker, judge a plan, enforce rate limits or expire
anything. Every response carries `X-Fixture: job-contract-v1`, so a fixture can never be mistaken for a controller.

**Reaching a status.** A new job starts as `RUNNING` and stays there unless something moves it. Two ways to move it:

- **A script** (`--script`): `{"rules": [{"objective_prefix": "nightly", "statuses": ["PLANNING", "RUNNING", "SUCCEEDED"]}], "default": ["RUNNING"]}`. A job takes the first rule whose prefix starts its
  objective, starts at the first status of the sequence, and moves one step on each read of the job (not of its result). The fixture refuses to start if a sequence makes a move that section 8.3 forbids.
- **The control path**, only with `--enable-control` and any valid bearer token. It is **test-only and not part of the contract**; when it is not enabled every `/fixture/` path is `404`.

| Control request | Effect |
|---|---|
| `POST /fixture/v1/jobs/{job_id}/advance` with `{"to": "NEEDS_HUMAN", "reason": "...", "needs": ["..."]}` | Moves the job to a status, if section 8.3 allows it (otherwise `409`). `reason` and `needs` are optional. `{"to": "CANCELLED", "stopping": true}` leaves a task still stopping (result `final: false`). |
| `POST /fixture/v1/jobs/{job_id}/advance` with `{"settle": true}` | The stopping task has stopped. |
| `POST /fixture/v1/templates` with `{"template_id": "pt-...", "risk_ceiling": "MEDIUM"}` | Registers a template for the first principal. |
| `POST /fixture/v1/templates/{template_id}/revoke` with `{}` | Revokes it. |
| `POST /fixture/v1/jobs/{job_id}/files` with `{"files": [{"path": "docs/guide.md", "change": "ADDED", "type": "file", "content_base64": "..."}]}` | Gives the job files, which its result then lists as `file` artifacts and the fetch route serves (section 13.4). Errata 1. |
| `POST /fixture/v1/jobs/{job_id}/producers` with `{"producers": [...]}` | Sets the entries of the result's `producers` (otherwise the fixture makes up a planner and one attempt with example identities). Errata 1. |
| `GET`, `POST` and `DELETE /fixture/v1/faults` | List, add and clear faults (section 13.3). Errata 1. |
| `POST /fixture/v1/callbacks` with `{"plain_http": true, "secrets": ["<64 hex>", ...]}` | Switches plain http for callbacks and/or replaces the secrets in force, newest first (`[]` takes the registration away). Addendum 1. |

A short session with the control path:

```bash
BASE=http://127.0.0.1:41873      # the base_url of the ready line
TOKEN=example-token-0123456789   # the token the fixture was started with
ISSUED=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EXPIRES=$(date -u -d '+5 minutes' +%Y-%m-%dT%H:%M:%SZ)     # GNU date; elsewhere: python3 -c 'import datetime as d; print((d.datetime.now(d.UTC)+d.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"))'
cat > envelope.json <<EOF
{"schema_version": "1.0", "intent_type": "job.submit", "target": "new", "idempotency_key": "demo-1", "issued_at": "$ISSUED", "expires_at": "$EXPIRES",
 "params": {"template_id": "pt-0123456789abcdef", "objective": "Update the install guide.", "risk": "LOW"}}
EOF
curl -sS "$BASE/api/v1/external-jobs/contract" -H "Authorization: Bearer $TOKEN"
JOB=$(curl -sS -X POST "$BASE/api/v1/intents" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" --data @envelope.json \
      | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["job_id"])')
curl -sS -X POST "$BASE/fixture/v1/jobs/$JOB/advance" -H "Authorization: Bearer $TOKEN" --data '{"to": "SUCCEEDED"}'
curl -sS "$BASE/api/v1/external-jobs/$JOB/result" -H "Authorization: Bearer $TOKEN"
```

### 13.2 The contract suite

`tests/job_contract_suite.py` is a mixin with the tests and no test cases of its own. It talks only HTTP and asserts only what a client can observe; the routes, intents, statuses, errors and limits it uses are read from the
index. A harness supplies `base_url`, two principals' tokens (`token_a` with a template in force, `token_b` without), a read-only and a submit-only token, a revoked template, `begin(status)` and `drive(job_id, status)`, and, since
errata 1, `produce(job_id, files)` (give the job's task a verified candidate commit that holds files) and `provoke_rate_limit()` with `end_rate_limit()`; since addendum 1, `callback_secrets()`, `allow_callback_http(on)`, `deliver_callbacks()`, `callback_time_passes(seconds)`, `end_callbacks()` and `restore_callbacks()` (the completion callback, tested against a receiver on 127.0.0.1 that the suite starts itself).
It holds at least 25 contract tests (the run reports the exact number): the contract read and version negotiation, submit and idempotency, every refusal, every status (one test each: reached, read, validated against both schemas, `final` checked against the index),
cancel in each stage, access, documents, the shape of every error body, and, since errata 1, the produced files (listed with size, digest and kind of change; fetched byte for byte with the hash header; refused for an unlisted pair,
another principal's job, `..`, an absolute path, a link, a submodule and a file over the limit), who produced the work and when, the replay of a lost answer, and a 429 with `Retry-After`.

Tests that only the fixture can promise are in a second mixin of the same file, `FixtureOnlyContractSuite`, and only `tests/test_job_contract_fixture.py` runs them: they are marked **fixture-only** and are the subject
of section 13.3. The real service is covered for the same behaviors as far as it can be driven deterministically: its real rate limit (`429` with `Retry-After`), and the replay of a lost answer, which is the same envelope sent again
and answered from the stored answer.

| Run | Command (from the repository root) |
|---|---|
| Against the fixture | `PYTHONPATH=src python3 -m unittest tests.test_job_contract_fixture` |
| Against the real service | `PYTHONPATH=src python3 -m unittest tests.test_job_contract_service` |
| The document against the index and the code | `PYTHONPATH=src python3 -m unittest tests.test_job_contract_doc` |

A **conforming controller** passes the suite. A **conforming client** is built from this document, uses nothing the document does not promise, and works against the fixture: run the fixture with `--enable-control`,
point the client at the printed `base_url`, and drive every status of section 8 (all nine can be reached) through the control path or a script.

### 13.3 Restart and fault acceptance (errata 1)

A client that keeps its own record of what it submitted (rules I2 and C3) has to be tested across the failures the contract describes: its own restart, a restart of the controller, a dropped connection, a `503`, a
`429`, a `409` while an earlier attempt is still running. The fixture can be made to produce each of them on purpose.

**A state file.** With `--state-file PATH` the fixture keeps all of its state in that one JSON file: the jobs and their statuses, results and produced files (small files as base64, bounded), the stored answers of
every idempotency key, the uploaded documents and the templates. It loads the file when it starts, and after every change it writes the file anew, to a temporary file in the same directory that is flushed and renamed over
the old one, so the file is whole at every moment. Tokens are not stored: start the fixture again with the same tokens, in the same order. A file that does not exist is a fresh start. A file that cannot be read, is not JSON, is cut
off or is not a state file of this fixture makes the fixture **refuse to start** with a plain message, and the file is left exactly as it was: the fixture never silently starts empty over a state you meant to keep.
Without the option, state stays in memory as before and a restart is a fresh fixture. Faults are not stored: they are a property of one run.

**Faults.** A fault is `{"kind": ..., "count": N, "match": ...}`, added with `POST /fixture/v1/faults` or at start with `--fault` (JSON, or `KIND[:COUNT[:MATCH]]`). `GET /fixture/v1/faults` lists the active ones and
how many requests are being held in flight, and `DELETE /fixture/v1/faults` clears them. `match` is an intent type (`job.submit`, `job.cancel`), a route id of the index (`contract`, `job`, `result`, `files`, `intents`,
`documents`) or `*` for every contract request (the default). `count` is how many matching requests are affected (1 to 1,000). The control paths and faults are served only with `--enable-control`; without it
the fixture answers `404` for them and `--fault` is refused at start. Control requests themselves are never faulted. Each kind, and what the contract tells a client to do about it:

| Kind | What the client sees | What the client does |
|---|---|---|
| `http_5xx` | The next `count` matching requests get `503 unavailable` with `Retry-After: 1`. Nothing was done and nothing is recorded. | Rule O4: wait, then resend the **same** envelope. The first success is the first use of the key (`idempotent_replay: false`). |
| `rate_limited_429` | The next `count` matching requests get `429 rate_limited` with `Retry-After: <retry_after>` seconds (default 2, 1 to 3,600). Nothing was done. | Wait the `Retry-After` seconds, then resend the same envelope (rule O4). |
| `drop_after_commit` | The next `count` matching requests are fully applied and recorded (and written to the state file), and then the connection is closed with no response at all. | Rules O1 to O3: the outcome is unknown, so send the same envelope again, never a new key. It gets its stored answer (`idempotent_replay: true`) and the same `job_id`. |
| `in_flight_409` | The next `count` matching requests are held in flight for `hold_seconds` (default 2, up to 30) before they run. An identical resend of the same key during that time gets `409 conflict`. | Rule I6: wait and resend the same envelope; after the original finished it gets the stored answer. The client MUST NOT assume that no job exists, and MUST NOT submit with a new key. |

A fault added at start, and a session that uses the state file and a fault:

```bash
python3 tests/fixtures/job_contract_server.py --port 0 --token "$TOKEN" --template pt-0123456789abcdef \
  --state-file ./fixture-state.json --enable-control --fault '{"kind": "http_5xx", "count": 2, "match": "job.submit"}'
curl -sS "$BASE/fixture/v1/faults" -H "Authorization: Bearer $TOKEN"
curl -sS -X POST "$BASE/fixture/v1/faults" -H "Authorization: Bearer $TOKEN" --data '{"kind": "rate_limited_429", "count": 1, "match": "result", "retry_after": 5}'
curl -sS -X POST "$BASE/fixture/v1/faults" -H "Authorization: Bearer $TOKEN" --data '{"kind": "in_flight_409", "count": 1, "match": "job.submit", "hold_seconds": 3}'
curl -sS -X DELETE "$BASE/fixture/v1/faults" -H "Authorization: Bearer $TOKEN"
```

The suite's fixture-only tests prove each of these: a job, its result, its stored answer, its uploaded document, its revoked template and its produced file are the same after a stop and a start; a damaged state file
is refused and left untouched; each fault behaves as the table says, and a faulted request that did nothing leaves nothing behind.

### 13.4 Produced files in the fixture (errata 1)

The fixture has no repository, so a test gives a job its files through the control path. `POST /fixture/v1/jobs/{job_id}/files` replaces the job's files with a list of
`{"path", "change", "type", "content_base64"}` (`change` is one of `ADDED`, `MODIFIED`, `DELETED`, `RENAMED`, `CHANGED`; `type` is `file`, `symlink` or `submodule`; at most 50 files, at most 3 MiB of content each).
For a file too large to send, `"generate": {"size": 10485761, "byte": "x"}` takes the place of the content (up to 1 GiB): the fixture makes `size` copies of one character when it serves or hashes the file, so that both limits of section 7.3 can be
tested without a large request; a generated file over 256 MiB is never built, and is listed with its size and no digest.

The fixture computes the size and the SHA-256 of what it will serve, lists a `file` artifact for every file that is not `DELETED`, and behaves as section 7.3 says: the hash header, `404` for a pair
that is not listed (and for a job that is not the caller's), `404` for a link and a submodule, `400` for a request that names no file, and `413` over 10 MiB (also over 256 MiB, where the file has no digest and no link). A job also reports `started_at` and `completed_at` and, unless a test sets them,
a planner and one attempt with the example identities `example-model-1` and `example-runtime`.

The answer to the attach request is `{"job_id": "job-...", "commit": "<the commit the artifacts name>", "files": [{"path", "change", "type", "size", "sha256"}]}`, with `size` and `sha256` as the result will list them (`null` where the contract says so).

Stop the fixture with Ctrl-C in its terminal or with `SIGTERM`; its state file is replaced atomically on every change, so it is whole whichever way it stops.

## 14. Change policy and version history

**Within version 1 only additive changes are made.** In version 1:

- A field is never removed or renamed and its meaning does not change.
- New optional request parameters and envelope fields MAY be added only if leaving them out keeps the old behavior.
- New response fields MAY be added. A client MUST ignore fields it does not know.
- New values MAY be added to an open set: a status (section 8.5), a task `state`, a decision `kind`, an artifact `kind`, an `error.type`, a check `outcome`. A client MUST handle a value it does not know without
  failing; for a status, as `UNKNOWN`.
- New error codes MAY be added; a client MUST treat an HTTP status it does not know by its class (4xx: do not retry the same request; 5xx: the outcome of an intent is unknown, section 11).
- New routes MAY be added. Existing routes keep their meaning.
- A limit MAY be raised. A limit MUST NOT be lowered below what version 1 promised without a new version.

**A breaking change is a new contract version.** Anything else (removing or renaming a field, changing a meaning, tightening a rule, removing a status or an error code, lowering a limit) is `contract_version: "2"`
with new schema files (`job-status-v2`, `job-result-v2`, `job-contract-v2`). A controller MAY then support both versions at once; the contract read lists them, and a client names the one it speaks
(section 4). The controller keeps serving version 1 for as long as it lists it.

**The schema files** are revised additively within version 1: a field added to a body is added to its schema. A schema file never changes in a way that makes a body that was valid in version 1 invalid.

### 14.1 Errata

An **erratum** is a set of additive changes within version 1, published when a consumer shows that version 1 cannot do something it needs. It uses only what the rules above allow: new optional fields, new values of an
open set, a new route, new limits and clarifications of rules. `contract_version` and `schema_version` stay `"1"` and `"1.0"`; an erratum never changes a field, a rule or an error that version 1 already had.
Every erratum is listed in the version history below and in `errata` of the machine-readable index, with the requests it answers, and each is covered by the contract suite, so that the fixture and a real controller
still pass the same tests. A body that was valid before an erratum is valid after it, and the suite keeps a copy of the earlier schemas to prove it. A client that was built before an erratum keeps working without a change; a client
that wants the new fields reads them when they are present.

**Version history.**

| Version | Date | Change |
|---|---|---|
| 1 | 2026-10-20 | First published contract. Routes, statuses, result packet and errors as delivered with the jobs (`docs/jobs-api.md`); added: the optional `contract_version` parameter and option, the contract read, the error `unsupported_contract_version`, the allowed-moves table, the machine-readable index, the status schema `job-status-v1`, the fixture server and the contract suite. |
| 1, errata 1 | 2026-10-20 | Additive changes that answer the requests B1 to B4 of the first consumer; `contract_version` stays `"1"` (section 14.1). B1: the artifact kind `file`, the fetch route `GET /api/v1/external-jobs/{job_id}/files` verified by SHA-256 (sections 7.3 and 9.1; rules F1 to F5, R8, R9), `files_changed[].change` values `ADDED`, `MODIFIED`, `DELETED` and `RENAMED`, the `type` of a link and a submodule, and the limits `file_fetch_bytes_max` and `file_hash_bytes_max`. B2: rule I11, how long idempotency keys are kept (section 11). B3: `producers`, `started_at` and `completed_at` in the result and the job read (sections 7.1 and 9.2; rule R7). B4: the fixture's `--state-file`, `--fault` and faults, and its file and producer control paths, with the fixture-only suite (sections 13.3 and 13.4). Clarification (2026-10-21, no wire change): every accepted job has its own tasks (section 7.1). |
| 1, addendum 1 | 2026-10-22 | Additive: the optional completion callback (section 14.2). The `job.submit` parameter `callback_url`, the `features` list of the contract read (`completion-callback`), the `callback` object of the job read, the events `job.finished` and `job.needs_human`, the signed pointer-only delivery with the headers `X-ForgeCommand-Event`, `X-ForgeCommand-Delivery`, `X-ForgeCommand-Timestamp` and `X-ForgeCommand-Signature`, the receiver rules K1 to K14, and rule P1 amended to say that polling remains the authority. `contract_version` stays `"1"`. The fixture sends signed callbacks, and `tests/fixtures/job_callback_verify.py` is a reference verifier. |


### 14.2 Addendum 1 (2026-10-22): completion callback

An **addendum** is an additive change within version 1 that adds an optional capability a client has to ask for: leaving it out keeps every behavior that version 1 had, so a client built before it keeps working without a change. This one lets a caller that cannot or does not want to poll quickly be told, with a signed notice, that **a read of its job is worth doing now**. **Polling is always available and remains the authority** (rule P1). A callback never changes a job, is never status and never evidence, and a site that does not use it (or cannot be reached by it) works exactly as before, only with the latency of its polling. `contract_version` stays `"1"`. The addendum is listed in `addenda` of the machine-readable index, and its parameter, field and limits are in the index and in `schemas/job-status-v1.schema.json`.

**Opt-in, on both sides.** A controller sends a callback only when (1) the administrator of the controller enabled callbacks for that one automation principal, naming the hosts the controller may send to (the deployment's opt-in, made at the controller's own command line, never over the API), and (2) the submission carries `callback_url`. A caller sends `callback_url` only when its own operator configured a receiver. **Plain `http` needs an explicit opt-in on both sides** (the controller's deployment setting and the principal's own permission; each is off by default), because the notice is only a pointer with no result in it and the signature and the timestamp still prevent a forgery or a replay: what `http` loses is confidentiality, and a notice can be dropped or delayed, which polling covers. **Each environment's setup states its answer**: the controller reaches the receiver over `https`, over explicitly allowed `http`, or not at all (polling only). All three are fully supported.

**The feature advertisement.** The contract read (section 4) lists `completion-callback` in `features`. A client MUST read it, once at start and when it reconnects, before it sends `callback_url`. A controller that does not know the parameter refuses the submission (`400 invalid_intent`, "These parameters are not accepted").

#### Rules for the sender (the controller)

- **K1. Events.** `job.finished` is sent once per job, when the result first reads `final: true` (section 8.2). `job.needs_human` is sent each time the derived status **enters** `NEEDS_HUMAN` from another status, at most 10 times per job; a job that is submitted already in `NEEDS_HUMAN` sends it. Nothing is sent for `BLOCKED` or any other status. More events may be added later (section 14).
- **K2. Detection.** The controller recomputes the status of the jobs that asked for a callback with the same derivation that serves the reads, at most every 5 seconds. A change is therefore noticed within a few seconds, not instantly. Detection never changes a job.
- **K3. The body** is JSON in this exact form, compact, with the keys in this order, and is signed exactly as sent. It is a pointer and nothing else: no result content, no plan text, no names.

```text
{"event":"job.finished","job_id":"job-0123456789abcdef","status":"SUCCEEDED","final":true,"result_url":"/api/v1/external-jobs/job-0123456789abcdef","schema_version":"1.0"}
```

  `result_url` is the path of the job read (section 7.1) on the controller; it is **informational** (rule K11). `schema_version` is `"1.0"`.
- **K4. The request** is a `POST` of that body with `Content-Type: application/json` and four headers:

| Header | Value |
|---|---|
| `X-ForgeCommand-Event` | The event name, for example `job.finished`. |
| `X-ForgeCommand-Delivery` | A UUID that identifies the delivery and **stays the same on every retry** of it. |
| `X-ForgeCommand-Timestamp` | Whole Unix seconds (digits only) at which the controller signed this attempt. |
| `X-ForgeCommand-Signature` | `sha256=` and the lower-case hexadecimal HMAC-SHA256 of the timestamp, a period and the body, keyed with the signing secret (rule K5). While a secret is being rotated, one such value per secret in force, separated by commas, the newest secret first. |

- **K5. The signature.** The signing secret is 32 random bytes shown to the administrator once as 64 lower-case hexadecimal characters. The **key is that text exactly as it was shown** (its 64 characters as ASCII bytes), not the 32 bytes it encodes. The signed bytes are the decimal timestamp exactly as in the header, a period (`.`), and the body bytes exactly as sent. The value is `sha256=` followed by the lower-case hexadecimal digest. Worked example (these values are for checking an implementation; they are tested):

  - secret: `00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff`
  - timestamp: `1792000000`
  - body: the line shown in rule K3
  - header: `X-ForgeCommand-Signature: sha256=f38656c3987298c181159e3630de04b962e0acb880797a85d5bdccc26318e5e4`

- **K6. Delivery.** Up to 4 attempts, the first at once and the others 10, 60 and 300 seconds after the attempt before (so the attempts start at about 0, 10, 70 and 370 seconds). **Any `2xx` answer is success.** Any other status, a redirect (which is **never followed**), a timeout of 10 seconds and a connection error are retried; after the fourth failure the delivery is `failed`. The answer's body is discarded. Delivery is **at least once** and survives a restart of the controller, so a receiver can see the same delivery twice. Delivery never delays, blocks or changes a job.
- **K7. Where it connects.** On every attempt the controller resolves the host afresh, refuses it if **any** address it resolves to is one the controller never contacts (link-local, unspecified, multicast, broadcast, reserved, and the IPv6 forms that translate to them), checks the host against the principal's list again, and connects only to the addresses it checked. An address refusal, a host that is no longer on the list and a principal whose callbacks were switched off end the delivery as `refused`, with no further attempt. The registration and the secrets are read in the step that starts an attempt and once more immediately before the request is sent; a principal switched off in between gets nothing. The one remaining window is a request already on the wire, which completes. **The host list is the boundary**: a listed name may resolve to a private or loopback address (a receiver on a private network or on the controller's own machine is a supported case), whereas link-local, unspecified, multicast, broadcast, reserved and translated forms are refused whatever the list says.
- **K8. Rotation.** The administrator can make a new secret and keep the earlier one for an overlap (24 hours unless chosen, at most 7 days). During the overlap each delivery carries a signature for every secret in force, so a receiver can change its secret without missing a delivery.
- **K9. What is never sent, logged, audited or returned.** The signing secret and an access token are never sent. The answer of the receiver is never kept. The query string of the address is sent only to the receiver, as part of the request, and is never logged, audited or returned: the controller's audit trail and evidence carry the host and a SHA-256 digest of the address. The address is stored sealed under the controller key, so a database restored on another machine cannot send to it (the delivery ends `refused` with `no_secret`).

#### Rules for the receiver

- **K10. Verify, in constant time.** A receiver MUST verify at least one signature in `X-ForgeCommand-Signature` against one of its secrets, comparing in constant time, and MUST treat a delivery that does not verify as not sent. It MUST reject a timestamp more than 5 minutes from its own clock (in either direction), and MUST deduplicate on `X-ForgeCommand-Delivery` for at least 24 hours (longer than the retries). It MUST ignore an event name it does not know.
- **K11. A trigger to read, nothing more.** A receiver MUST treat a callback only as a reason to read the job, never as status or as evidence. It SHOULD derive the read URL from its own configured base URL and the `job_id`, because `result_url` is informational: it never follows an address taken from a notice.

#### The request, the read and the refusals

- **K12. The read.** `job.callback` (section 7.1) is `null` for a job that asked for no callback, and otherwise `{"transport": "https", "events": [...]}`. Each event is `{event, delivery_id, state, attempts, last_error, delivered_at}` in the order the events were queued. `state` is `pending`, `delivered`, `failed` or `refused`; `attempts` is 0 to 4; `last_error` is `null` or a code from a closed set (`http_status`, `redirect`, `timeout`, `unreachable`, `certificate`, `too_large`, `address`, `host_not_allowed`, `http_not_allowed`, `registration_retired`, `no_secret`), `no_secret` also covering a stored address or secret that cannot be unsealed, never a word the receiver said; `delivered_at` is a timestamp or `null`. The address is never in any read.

```json
{
  "callback": {
    "events": [
      {
        "attempts": 2,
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

- **K13. Refusals.** A `callback_url` that is not an absolute address (a relative one, a scheme other than `https` and `http`, credentials, a fragment, a space, more than 2,048 bytes) is `400 invalid_intent`. A `callback_url` that this principal's callbacks do not allow is `422` `JobRefused` and nothing is created: the principal has no callbacks enabled, the host is not on its list, the port is not 80, 443 or 1024 to 65535, or the scheme is `http` while the deployment's setting or the principal's own permission is off. No message repeats the address. `callback_url` is part of `params`, so the same key with another address is `409 conflict` (rule I5). The address is stored only to deliver to, sealed. Because the signature is the authentication, a receiver should not need a secret in the query string.
- **K14. Conformance.** The fixture (section 13.1) sends correctly signed callbacks, and `tests/fixtures/job_callback_verify.py` is a reference verifier a receiver may copy: `verify(headers, body, secrets, now)` returns one of `valid`, `missing_header`, `bad_timestamp`, `stale_timestamp`, `bad_signature` or `no_secret`. The contract suite tests the callback against both the fixture and the real service.
