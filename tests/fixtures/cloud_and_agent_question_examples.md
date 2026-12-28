### Cloud permission for one request, and questions from a running agent

**Cloud permission belongs to the request.** A Work request uses a cloud route only when a person chose it for that request. The choice is an append-only row in `request_cloud_events`, never a
repository grant. Reading the ledger, one request's rows are in order of `event_id`, and the newest row decides:

| Column | Meaning |
|---|---|
| `event_id` | Increases with every row. The newest row of a request is its present state. |
| `request_id` | The Work request (`rq-` and 16 hex digits). |
| `repository_id` | The repository the choice is for (for a group, its first member; `group_json` names them all). A new project is `local/` and its name. |
| `choice` | `ALLOW` (a person allowed cloud use), `LOCAL` (kept local; this is also what a request gets when nobody chose), or `REVOKED`. |
| `actor`, `actor_account_id` | Who chose, and the account that device belonged to then. |
| `is_local`, `is_human`, `prospective` | The facts about the actor and whether the project did not exist yet. |
| `repository_event` | The newest event of the repository's own cloud ledger when the choice was made. A later `REVOKED` of the repository stops the request too. |
| `group_json` | For work across a group: the reviewed snapshot (`group_id`, `created_event`, `members`) and each member's `repository_events`. |
| `occurred_at` | When. |

Every use reads the receipt again together with the cloud settings, the lock, the actor's account and rights, and the repository ledger. Anything unreadable, unknown or changed since means "not used".
A plan made before schema 69 has no origin row (`plan_cloud_origins`), so it fails closed as `REQUEST_UNPROVEN`; work that belongs to no request (an automation job) records no choice and stays local.
The audit events are `REQUEST_CLOUD_CHOICE` (details: `request_id`, `repository_id`, `choice`, `event_id`, `account_id`, `is_local`, `is_human`, `prospective`, `repository_event`, `group_json`) and
`REQUEST_CLOUD_REVOKED` (details: `request_id`, `event_id`).

**Choose cloud for work across a group.** Send `allow_cloud` together with the group snapshot you reviewed. If the group's members changed since, the request is refused ("The group's members changed after you reviewed the cloud choice. Review the group and submit again. Nothing was sent.") and nothing is created.

```json
{
  "schema_version": "1.0",
  "intent_type": "work.submit",
  "target": "work",
  "params": {
    "request": "Rename the shared field in both services",
    "group_id": "example-group",
    "group_snapshot": {"group_id": "example-group", "created_event": 12, "members": ["example/api", "example/web"]},
    "allow_cloud": true,
    "risk": "LOW"
  },
  "idempotency_key": "ui-0123456789abcdef",
  "issued_at": "2026-10-25T12:00:00Z",
  "expires_at": "2026-10-25T12:05:00Z",
  "precondition_digest": "0000000000000000000000000000000000000000000000000000000000000000"
}
```

`precondition_digest` is read from `GET /api/v1/intents/precondition?type=work.submit&target=work`. The facts list only the groups the reader may ask across (edit access on every member), so another group's
members are never shown, and a change to a group the reader cannot use does not change their digest. If the group changes after a request has its receipt, answering a clarification or adding a direction
does not fail the work: it is planned again locally, and the card says so.

**`request.revoke_cloud`** (target a request id; scope `work:submit`; human only; the **edit** level on the request's project, and on every member for a group). It stops every later cloud call of that request by
adding a `REVOKED` row. Calls already made and their evidence stay. Nothing renews the permission except a person's own `request.allow_cloud`. It refuses a request whose newest row is `LOCAL` or that has none (there is nothing to stop). Stopping a request that is already stopped succeeds, says `already_stopped`, and writes nothing. Read
`GET /api/v1/intents/precondition?type=request.revoke_cloud&target=rq-0123456789abcdef`; the facts are `{"request_id": "rq-0123456789abcdef", "receipt": {"event_id": 3, "choice": "ALLOW"}}` (`receipt` is `{}` when the
request has none), and the digest goes stale as soon as a new row is written. The request view carries `cloud_revocable` and the dashboard shows "Stop cloud use" on the card.

```json
{
  "schema_version": "1.0",
  "intent_type": "request.revoke_cloud",
  "target": "rq-0123456789abcdef",
  "params": {},
  "idempotency_key": "ui-1a2b3c4d5e6f7a8b",
  "issued_at": "2026-10-25T12:00:00Z",
  "expires_at": "2026-10-25T12:05:00Z",
  "precondition_digest": "1111111111111111111111111111111111111111111111111111111111111111"
}
```

**`request.answer_agent`** (target a request id; scope `work:submit`; human only; the **edit** level). A running agent may ask one question at a time (at most 16 in an attempt; see
[Questions from a running agent](development/live-agent-questions.md)). The request view lists the waiting ones in `agent_questions` (`question_id`, `task_id`, `attempt_id`, `question`, `state`,
`created_at`, `expires_at`; never an answer). The question is the agent's own words and is not verified. Params: `question_id` (`question-` and 40 hex digits), `task_id` (a step of this request), `answer`
(1 to 8,000 characters). The answer is relayed to the agent and its provider, so an answer that looks like a password, key or token is refused (HTTP 400, `invalid_intent`; nothing is stored or delivered). `ANSWERED`
means saved; `DELIVERED` means the waiting session read it. An answer saved after the agent had stopped waiting is shown on the request in `agent_answers_undelivered` as not delivered.

```json
{
  "schema_version": "1.0",
  "intent_type": "request.answer_agent",
  "target": "rq-0123456789abcdef",
  "params": {"question_id": "question-0123456789abcdef0123456789abcdef01234567", "task_id": "T-a", "answer": "Use the blue theme."},
  "idempotency_key": "ui-2b3c4d5e6f7a8b9c",
  "issued_at": "2026-10-25T12:00:00Z",
  "expires_at": "2026-10-25T12:05:00Z",
  "precondition_digest": "2222222222222222222222222222222222222222222222222222222222222222"
}
```

The audit events of a question are `AGENT_QUESTION_ASKED`, `AGENT_QUESTION_ANSWERED`, `AGENT_QUESTION_DELIVERED`, `AGENT_QUESTION_EXPIRED` and `AGENT_QUESTION_ABANDONED`; they hold identities and states, never the
question or answer text.
