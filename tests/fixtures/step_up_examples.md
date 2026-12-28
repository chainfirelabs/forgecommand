### Step-up confirmation for one approval

**`POST /api/v1/step-up`** (the private-network listener, with the same Host and Origin checks as sign-in; 4 KiB). The signed-in account proves it is present for ONE approval: `skills.approve_command` of one skill, or `publication.approve_local` of one publication plan (a session with `publication:approve`, a human, not the emergency administrator). Body: `purpose` (`skills.approve_command` or `publication.approve_local`), `target` (the skill id, or the plan's 64-hex `plan_digest`; the plan is read with `GET /api/v1/tasks/{task_id}/publication-plan?ref=<full ref>&expected_ref_sha=<40 or 64 hex | ABSENT>`), and the account's own factors: `password` if it has one, `code` (the 6-digit authenticator code) if it has an active authenticator. A factor the account does not have is not asked for. An account with neither factor gets 403 with the words that point to the command line.

```json
{"purpose": "skills.approve_command", "target": "example-skill", "password": "<the account's password>"}
```

The answer (200), shown once:

```json
{"schema_version": "1.0", "step_up": {"proof": "<22 characters>", "purpose": "skills.approve_command", "target": "example-skill", "method": "password", "expires_at": "2026-10-26T12:02:00Z", "expires_in_seconds": 120, "note": "Use this proof once, in the approval itself (params.step_up). It works for this skill only, in this session, for 2 minutes."}}
```

`method` is `password`, `authenticator` or `password+authenticator`. Then send the approval as usual, with the proof in its params (and never in an address or a preview):

```json
{"intent_type": "skills.approve_command", "target": "example-skill", "params": {"based_on": 7, "asset": "scripts/summarize.py", "arguments": [["{path}"]], "step_up": "<the proof>"}}
```

- **Single use, bound, short.** The proof is 128 random bits, held in the controller's memory only (a restart ends every proof; only its SHA-256 is kept), bound to the session or device, the account, the purpose and the skill, and valid for 120 seconds. It is consumed when the approval is carried out; a proof that is missing, unknown, used, expired or earned for something else approves nothing (a mismatched proof is spent too).
- **Not part of the stored request.** The request digest leaves the proof out (it is replaced by a marker), so a replay with the same idempotency key replays the recorded outcome and needs no new proof. The password and code are never part of an intent, the audit, a log or any read.
- **Waits.** A wrong password or code answers 401 (the page treats it as a wrong answer, not a signed-out session) and counts like a wrong sign-in, per address and per account name; the fifth wrong answer within ten minutes starts a wait, answered 429 with `Retry-After`, and each failure after a wait makes the next one longer. A request that carries a valid credential is never held up by this, and one mistype locks nothing. An authenticator code works once.
- **Audit.** `STEP_UP_GRANTED` and `STEP_UP_REFUSED` rows (account, role, purpose, skill, method and the step-up id; never a secret). A publication approval that spends a proof also writes `STEP_UP_USED` (account, purpose, plan digest, step-up id and `reauthenticated_by`), linked to the intent; its result and a failure after the proof was spent carry `reauthenticated_by` (`password`, `authenticator`, `password+authenticator`; `local` at the workstation; `none (token granted publication:approve at the workstation)` for a token) and `step_up_id`. A proof sent by a workstation or token principal is ignored and never spent. The settings change an approval makes records `actor_role`, `account_id`, `reauthenticated_by` and `step_up_id`.

**`GET /api/v1/skills/offers`** (operators and administrators; the workstation): every agent-created skill that is not enabled, and every starter skill that has not been turned on. Derived on every read; nothing is stored. Each item carries `kind`: `agent-created` or `starter`.

```json
{"schema_version": "1.0", "readable": true, "words": null, "offers": [{"id": "changelog-style", "name": "Changelog style", "scope": "project:example/app", "status": "registered", "installation_wide": false, "owner": "ac-0123456789abcdef", "package": "0123456789ab", "from": "rq-0123456789abcdef", "validation": {"state": "passed", "checks": [{"adapter_kind": "example-kind", "verdict": "PASS", "findings": 0, "words": null}]}, "evidence": {"state": "passing", "runs": [{"fixture": "basic", "adapter_kind": "example-kind", "result": "PASS", "when": "2026-10-26T11:00:00+00:00", "current": true, "evidence_verifies": true}]}, "can_enable": true, "words": "A current fixture run of this package passed, so an operator can enable it now."}]}
```

`validation.state` is `passed`, `failed` or `not_checked`; `evidence.state` is `passing`, `not_passing` or `none`. A skill limited to a project is listed to a reader of that project (and to administrators); installation-wide ones to every operator.

A `starter` item has `id`, `name`, `description`, `version`, `package` (a short digest), `status` `off`, `can_enable` (true only for an administrator, and only when the installed package is intact and the id is free) and `words`; its `scope`, `owner`, `installation_wide`, `from` and `evidence` are empty. A starter whose id is used by another registry entry stays listed with `can_enable` false and words that say so. The Skills and Tools page shows each starter as a card with a required "Give it to" choice (the whole installation or one project, nothing preselected) and a Turn on button for administrators; the project list is the readable repositories from `GET /api/v1/repositories`.

**`GET /api/v1/keys/names`** (operators and administrators; the workstation): the stored API keys an operator may name in a tool connection, for the Skills and Tools page's picker. Names, allowed hosts and whether the key is in order; never a value, a source, a path, a digest or a version. SSH keys are not listed.

```json
{"schema_version": "1.0", "keys": [{"name": "example-key", "hosts": ["tools.example.test"], "state": "ok"}], "note": "These are the names of keys an administrator stored. A connection may use a key only for the hosts listed. Values are never shown."}
```

**`GET /api/v1/skills/registry`** (operators and administrators; the workstation): the registry as the Admin page shows it (skills, connections, assignments and script approvals; no address, key value, program or package content), with the settings `version` a change is based on. `GET /skills` is the page that uses these routes; `GET /api/v1/session` carries `skills_page.available` so other pages can offer its tab.

The answer also carries `reader`, facts about the caller that the page uses to decide which changes to offer. It grants nothing: the controller judges every change again when it is previewed and sent. Reading it never counts as use of an admin session.

```json
{"reader": {"can_send": true, "session_missing": false, "upload_refusal": null, "projects": {"example/app": {"edit": true, "own_edit": true}}}}
```

`can_send` is false when the device or sign-in may not send a registry change (a read-only device). `session_missing` is true for an administrator account, other than at the workstation, with no live admin session. `upload_refusal` is the sentence the upload route would give this caller for a skill file now, or `null`. `projects` lists each project the caller may read, with `edit` saying whether the caller holds the edit level on it, and `own_edit` saying whether the caller's own rights give that level: it owns the project or the project was shared with it at the edit level or higher. Being an administrator does not count for `own_edit`.
