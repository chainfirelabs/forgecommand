# Work projects v1

The back-end contract for **work projects**: conversation workspaces that requests belong to. A client (the dashboard, a command-line tool, a script) can list a person's projects, read the thread of one, queue
instructions, answer the questions the controller is waiting on, pause, resume, end and continue a project, and keep a few personal preferences. This is the normative text for what the controller stores and serves; the examples are checked against the code
by `tests/test_work_projects_doc.py`.

Contents: [1 Glossary](#1-glossary) · [2 Tables and states](#2-tables-and-states) · [3 Roles and authority](#3-roles-and-authority) · [4 Intents](#4-intents) · [5 Reads](#5-reads) ·
[6 The thread: what the controller writes](#6-the-thread-what-the-controller-writes) · [7 Instructions](#7-instructions) · [8 Decisions](#8-decisions) · [9 Scope decisions](#9-scope-decisions) ·
[10 Limits](#10-limits) · [11 What later packages add](#11-what-later-packages-add)

Changed by FC-31.2 (migration 073): the pause ledger, the four project controls (section 4.6), a reason when a person cancels a step (4.7), the `around` read and the message link (section 5), and the thread sentences
for them (section 6).

Changed by FC-32.1a (migration 074): archive, unarchive, delete and recover a project (section 4.8), the deleted list and the member names in the reads (section 5), sharing by an exact account name (section 4.2),
and the authorized hard purge with its ledger `work_project_purges` (section 4.9).

**Names used in examples.** The repository `example/repository`, people with the member ids `member-alice` and `member-bob`, and identifiers with readable placeholders (`pj-0123456789abcdef`).

## 1. Glossary

- **Repository.** What the code, the access rules, `project_grants`, `project_owners` and `ui_layouts.project_id` call a "project". Nothing existing is renamed.
- **Work project.** The new conversation workspace. In code and SQL it is always `work_project` / `work_project_id` (prefix `pj-` and 16 hex digits). The interface calls it a "project". A work plan id starts with
  `wp-`; the two are never interchangeable, and each is refused where the other belongs.
- **Member.** A person, identified by their account id, or by their principal id when they have no account.
- **Thread.** The ordered messages of a work project (`project_messages`), numbered by `seq` from 1.
- **Decision.** A question the controller is waiting on a person for, mirrored from where it really lives.
- **Instruction.** Something a person queued to be done next in a project.

## 2. Tables and states

| Table | Holds | Changes |
|---|---|---|
| `work_projects` | the project: name, owner, state, times, retention, and what it was started on (`subject_kind`, `subject_ref`, `subject_group_event`, below) | the name, the state and `last_activity_at`; the id, the owner and the creation time never change; the subject is set once |
| `work_project_events` | history of the project (`CREATED`, `RENAMED`, `STATE`) | append-only |
| `work_project_members` | member and role (`viewer`, `collaborator`, `owner`) | role changes and removals; exactly one `owner` row, fixed |
| `work_project_member_events` | history of members (`GRANTED`, `CHANGED`, `REMOVED`) | append-only |
| `work_project_repositories` | `LINKED` and `UNLINKED` events with a source (`selected`, `request`, `backfill`) | append-only |
| `work_project_requests` | which project each request belongs to | immutable |
| `work_project_plans` | which plans (and so tasks) belong to which request | immutable |
| `project_messages` | the thread | immutable |
| `project_projector_cursors` | how far each source was read | updated |
| `project_instructions`, `project_instruction_events` | queued instructions and their states | instructions immutable; events append-only |
| `decisions`, `decision_events` | decisions and their states | decisions immutable; events append-only |
| `account_preferences` | one value per person and key | updated in place, audited |
| `work_project_holds` | the pause ledger of a whole project (`HOLD`, `RELEASE`, with a reason, actor and intent) | append-only; independent of `task_hold_events` |
| `project_instruction_documents` | the files a queued instruction holds (FC-32.3, section 14): the instruction, the document id and whether the person sent it anyway | append-only; deleted only by the purge of its project |
| `project_path_grants` | the directories agents of a project may read, read-only (FC-32.2, section 13): the validated path, the configured root it lies in, the decision that allowed it, who and when, and, once, its revoke | append-only except one revoke (three columns, set once); deleted only by a purge of its project |
| `work_project_purges` | one row for each purged project: the recovery date it was planned for, the plan digest, who, when, and how many rows of each table were removed | append-only; finished once; the only thing that lets the delete refusals above be passed (section 4.9) |
| `tool_gateway_calls` | the tool gateway's record of what an agent asked a tool server to do (schema 88, not a work-project table; listed because the schema-wide table check names every table): one row for each start, end or refusal, with only hashes and sizes of the arguments and result | append-only evidence, never authority |

**The subject of a project (FC-32.1b).** Three nullable columns of `work_projects` say what the project's first request was about: `subject_kind` is `repository`, `group` or `new`; `subject_ref` is the repository id,
the group id or the new project's name; `subject_group_event` is, for a group, the id of the group's `CREATED` event (a group deleted and made again is another group). They are empty together ("not recorded"), and a
trigger lets them be set once and refuses any later change. A project made by a submit records its subject when its first request file says what it is about; a request that is still being sorted, a question and an
older project are filled in later by the projector from the earliest request file when that file says (and the file can be read), and otherwise stay "not recorded": nothing is guessed. A subject is a record and grants nothing.

**Project states:** `ACTIVE`, `COMPLETED`, `ENDED`, `ARCHIVED`, `DELETED`. A project starts `ACTIVE`. End moves `ACTIVE` or `COMPLETED` to `ENDED` (and sets `closed_at`); Continue moves `ENDED` or `COMPLETED` back to `ACTIVE`
(and clears `closed_at`); each writes a `STATE` event. Archive moves any state but `DELETED` to `ARCHIVED`, Delete moves any state but `DELETED` to `DELETED` (and sets `deleted_at`), and Unarchive and Recover put back the state
the project had, which the `STATE` event records (`from`, `to`, `action`); nothing sets `COMPLETED` yet. **Paused is not a state:** a project is paused while the newest row of `work_project_holds` for it is a `HOLD`.
**Instruction states:** `QUEUED`, `STARTED`, `APPLIED`, `WITHDRAWN`. Reason codes: `withdrawn`, `access_lost`, `project_inactive`, `refused` (for `WITHDRAWN`; ending a project withdraws its queued instructions as `project_inactive`, and its audit row says `project_ended`); the end state of the request in lower case: `answered`, `approved`, `published`, `cancelled`, `failed` or `expired` (for `APPLIED`).
**Decision states:** `PENDING`, `ANSWERED`, `APPLIED`, `SUPERSEDED`, `EXPIRED`. Sources: `plan_confirmation`, `clarification`, `agent_question`, `directory_access` (FC-32.2, section 13), `cloud_analysis` (FC-32.3, section 14), `instruction_refused` (P12-04 part 2, section 8, migration 091) (`rejection` and `policy` are reserved).
**Message kinds:** `operator`, `controller`, `controller_explained`, `decision`, `decision_answer`, `event`.

**Not work project tables.** `folder_bindings` (migration 079), `folder_writes` and `folder_write_events` (migration 080) record a person's own folder and the writes of approved results to it. They name no project, and no work project purge touches them; a row of any of the three is never changed and never removed.

**Machine tables (not work project tables).** `worker_job_end_identities`, `machine_endpoint_baselines` and `machine_endpoint_baseline_events` (migration 083) keep the model server identity a remote machine's worker reported when a job ended, and the identity each machine last showed on a passed test job; only names and digests are kept. `machine_telemetry_grants` and `machine_telemetry_challenges` (migration 084) record which machines an administrator allowed the controller to read operating-system telemetry from, for one endpoint and until an expiry, and the nonces it issued; never the readings. `user_documents`, `user_document_versions` and `docs_sync_runs` (migration 085) record the documents a person put in the documents folder, every version of each (a version only ever loses its stored text, once, when it is pruned) and the log of each sync, upload or remove; the runs may be pruned, the documents and versions never. None of them names a project, and no work project purge touches them.

**Add journal and project cache tables (not work project tables).** `project_adds` (migration 092) is the journal of each confirmed "add a project": which folder or entry the add made, by the device and inode it saw, so a start-up puts right an add that stopped half way; a row is never deleted. `project_add_plan_reads` (migration 093) counts the plan reads of "add a project" for each account so the hourly limit survives a restart; it holds no path and nothing the person typed. `machine_project_bases` (migration 094) is the controller's own record of the bases it shipped to a machine that can hold a project cache and that the machine accepted (at most 16 for each machine and repository); it is hygiene, not authority, and dropping it only means the next job ships a full bundle. `worker_job_input_events` (migration 094) is the append-only record of the one replacement a job's bundle may have (old and new digests and sizes, the prerequisites dropped). `machine_skills_flags` (migration 096) holds, for each machine, how many skills mismatches in a row it has reported and whether its skills flag is set, with who cleared the flag, when and why. `machine_folders_flags` (migration 099) holds, for each machine, how many folder copies in a row did not match their manifest and whether its folders flag is set, with who cleared the flag, when and why. None of them names a work project, and no work project purge touches them.

**Add journal (not a work project table).** `project_adds` (migration 092, FC-M2P2-PX1h-2a) has one row for each confirmed "add a project" (a folder that already exists, a Git repository started in one, or a repository cloned into the managed folder). It records who confirmed the add, the digest of the plan they confirmed, the registry id and folder, and, by device and inode, the folder entry the add made, so that a start-up can put right an add that stopped half way and remove only that entry. The fields that say what the add is never change, a recorded identity never changes, only the legal state steps are allowed (`started`, `created`, `moved`, `done`, `abandoned`, `lost`), a row is never deleted, and at most one add per registry id is in flight. A work project purge does not touch it. It holds no secret, no file content and no credential. `project_add_plan_reads` (migration 093, FC-M2P2-PX1h-2b-R1b) keeps the "60 add plans per account per hour" limit in the database: one row for each counted plan read of "add a project", holding only the account and the time of the read (no path, no project id, nothing the person typed); rows older than an hour are deleted by the next counted read, so a restart does not give an account a fresh hour.

## 3. Roles and authority

| Role | Level it maps to | May |
|---|---|---|
| `viewer` | read | read the project, its thread, instructions and decisions |
| `collaborator` | edit and review | also ask for work in the project, link and unlink repositories, queue instructions, answer decisions, pause and resume the project |
| `owner` | approve | also rename the project, give and remove roles, withdraw anyone's instruction, end the project and continue it, archive and unarchive it, delete it and recover it |
| administrator | every project | everything (an administrator account, or the workstation) |

Rules that never change:

- **A role only narrows.** It never adds access to a repository. Whatever reaches a repository (asking for work, linking it, starting a queued instruction, answering a decision that would run there) is also judged by
  the repository rules for that repository, at the moment it runs.
- **Not a member means not found.** A person who is not a member gets exactly the answer a missing project gets (`404`), from every intent and every read.
- **Before the first account exists** every person's device reads and acts on every project, as with requests; a service reads them all and acts only through a role it holds.
- Reads never write. No model is called on any path of this contract.

## 4. Intents

All are sent as usual to `POST /api/v1/intents` with an idempotency key and, for the human decisions here, the `precondition_digest` from `GET /api/v1/intents/precondition?type=...&target=...`. A stale digest is
refused with `412`; a repeated key replays the first result. Each block below shows the envelope's `intent_type`, `target` and `params`, and the `result` it returns.

### 4.1 `work.submit` with a project

`work.submit` takes an optional `params.work_project_id`. Without it a new project is created, owned by the asker and named from the first line of the request (at most 80 characters, cut at a word, with an
ellipsis; "New project" when empty). With it, the asker needs the collaborator role. The result gains `work_project_id`. `job.submit` always starts a project of its own, owned by the automation principal.

### 4.2 Project intents (target: the project id)

<!-- example: work_project.rename -->
```json
{"envelope": {"intent_type": "work_project.rename", "target": "pj-0123456789abcdef", "params": {"name": "Documentation cleanup"}},
 "result": {"work_project_id": "pj-0123456789abcdef", "name": "Documentation cleanup", "changed": true}}
```

<!-- example: work_project.member_set -->
```json
{"envelope": {"intent_type": "work_project.member_set", "target": "pj-0123456789abcdef", "params": {"member_id": "member-bob", "role": "collaborator"}},
 "result": {"work_project_id": "pj-0123456789abcdef", "member_id": "member-bob", "role": "collaborator", "changed": true}}
```

<!-- example: work_project.member_remove -->
```json
{"envelope": {"intent_type": "work_project.member_remove", "target": "pj-0123456789abcdef", "params": {"member_id": "member-bob"}},
 "result": {"work_project_id": "pj-0123456789abcdef", "member_id": "member-bob", "removed": true}}
```

<!-- example: work_project.repository_link -->
```json
{"envelope": {"intent_type": "work_project.repository_link", "target": "pj-0123456789abcdef", "params": {"repository_id": "example/repository"}},
 "result": {"work_project_id": "pj-0123456789abcdef", "repository_id": "example/repository", "linked": true, "changed": true}}
```

<!-- example: work_project.repository_unlink -->
```json
{"envelope": {"intent_type": "work_project.repository_unlink", "target": "pj-0123456789abcdef", "params": {"repository_id": "example/repository"}},
 "result": {"work_project_id": "pj-0123456789abcdef", "repository_id": "example/repository", "linked": false, "changed": true}}
```

`member_id` is an account id, an account name (account names are unique regardless of letter case, so "bob" finds the account "Bob"; the controller looks the name up and records the account's id; there is no list and no search of accounts, and a name that matches nothing gets the same "not
known" answer as any other unknown person), or the id of a principal that belongs to no account (a device of an account is shared through its account). The role is `viewer` or `collaborator`: the `owner` role cannot be given or taken. A link needs a registered
repository that the **actor** may already ask for work on. Links are records: they are shown, and they do not by themselves change what a request may do.

### 4.3 Instruction intents

<!-- example: project.instruction.queue -->
```json
{"envelope": {"intent_type": "project.instruction.queue", "target": "pj-0123456789abcdef", "params": {"text": "Then update the changelog."}},
 "result": {"instruction_id": "in-0123456789abcdef", "work_project_id": "pj-0123456789abcdef", "position": 1, "state": "QUEUED"}}
```

<!-- example: project.instruction.withdraw -->
```json
{"envelope": {"intent_type": "project.instruction.withdraw", "target": "in-0123456789abcdef", "params": {}},
 "result": {"instruction_id": "in-0123456789abcdef", "state": "WITHDRAWN", "reason_code": "withdrawn"}}
```

Withdrawing is for the instruction's author or the project's owner, while it is still `QUEUED`.

### 4.4 Answering a decision

<!-- example: decision.answer -->
```json
{"envelope": {"intent_type": "decision.answer", "target": "dc-0123456789abcdef", "params": {"choice": "recommended"}},
 "result": {"decision_id": "dc-0123456789abcdef", "state": "APPLIED", "choice": "recommended", "applied": "work.confirm"}}
```

`choice` is `recommended`, `alternative` or `other`; `other` carries `params.text` (an answer in the person's own words, at most 8,000 characters, and never a secret).

### 4.5 A personal preference (target: the key)

<!-- example: preference.set -->
```json
{"envelope": {"intent_type": "preference.set", "target": "work.submit_default", "params": {"value": "steer"}},
 "result": {"key": "work.submit_default", "value": "steer", "version": 1, "changed": true}}
```

The only key is `work.submit_default`: `queue` (the default when nothing is stored) or `steer`. It is the person's own: it is worked out from who is signed in and is shared by every device of an account.

### 4.6 Pause, resume, end and continue a project (target: the project id)

<!-- example: work_project.pause -->
```json
{"envelope": {"intent_type": "work_project.pause", "target": "pj-0123456789abcdef", "params": {"reason": "Waiting for the review meeting"}},
 "result": {"work_project_id": "pj-0123456789abcdef", "paused": true, "reason": "Waiting for the review meeting",
            "message": "The work project is paused. Nothing new of it starts; steps already running finish, and nothing is canceled. Resume it when you are ready."}}
```

<!-- example: work_project.resume -->
```json
{"envelope": {"intent_type": "work_project.resume", "target": "pj-0123456789abcdef", "params": {"reason": "Review is done"}},
 "result": {"work_project_id": "pj-0123456789abcdef", "paused": false, "reason": "Review is done",
            "message": "The work project is resumed. Its steps start again as they would have. A step you held yourself stays held until you release it."}}
```

<!-- example: work_project.end -->
```json
{"envelope": {"intent_type": "work_project.end", "target": "pj-0123456789abcdef", "params": {"reason": "The scope changed, so this work is no longer needed"}},
 "result": {"work_project_id": "pj-0123456789abcdef", "stopped": 1, "could_not_stop": 0, "outcomes": [{"kind": "request", "id": "rq-0123456789abcdef", "outcome": "STOPPED", "state": "CANCELLED"}],
            "outcomes_truncated": false, "ended": true, "complete": true, "queued_instructions_withdrawn": 0, "decisions_superseded": 0,
            "message": "The work project is ended. 1 unfinished item was stopped. The work already produced is kept. You can continue the work project later."}}
```

<!-- example: work_project.continue -->
```json
{"envelope": {"intent_type": "work_project.continue", "target": "pj-0123456789abcdef", "params": {}},
 "result": {"work_project_id": "pj-0123456789abcdef", "state": "ACTIVE",
            "message": "The work project is active again. Work that was canceled does not restart by itself; ask for it again, or queue an instruction."}}
```

- **Pause is a ledger, not a state.** While a project is paused, no task that belongs to it (through its requests and their plans) gets a new attempt, and none of its queued instructions starts. A step that is
  running finishes its current step: there is no interrupt, and nothing is canceled. Planning that is already running may finish, and the tasks of its plan then wait. The dispatch selections and the one check every
  start goes through (`refuse_if_held`) ask this ledger. The task read models say **"Paused with its work project"**, apart from "Waiting — held by a person".
- **Two ledgers, never mixed.** `work_project_holds` and `task_hold_events` are independent. Releasing a task (`task.release_hold`) or confirming a corrected plan never lifts a project's pause, and resuming a project
  never lifts a person's hold on one task.
- **Refusals are plain and change nothing:** pausing a project that is not `ACTIVE` or is already paused; resuming one that is not paused; ending one that already ended (or is archived); continuing one that is `ACTIVE`.
  `reason` is optional for pause and resume and required for end: 1 to 500 characters of plain text, never a secret. A pause or resume digest covers the project's state and its newest pause event, so a stale
  decision is refused with `412`.
- **End is one intent with a result for each item** (like `changeset.stop`). It cancels every task of the project that has not ended through the same `cancel_task` every cancel takes (leases, remote attempts and partial
  work are handled there; nothing is deleted), and every request that has not been confirmed, and records the reason on each item ("The work project was ended: ..."). Each item is judged by the repository rules for the
  person: a role in a project only narrows them, so an item the person may not cancel is listed as `NOT_STOPPED` with its reason. If any item could not be stopped the project is **not** ended (`ended` is false): the
  stops that happened stay, and ending again stops the rest. When all are stopped, in one transaction the project's queued instructions are withdrawn, every still-`PENDING` decision of the project (of every source, including `cloud_analysis` and `directory_access`) becomes `SUPERSEDED` with the reason "The project was ended: ..." (one event, one thread message and one `DECISION_SETTLED` audit row each; the result counts them in `decisions_superseded`), and the project becomes `ENDED`. Closing a question never allows, approves, answers or sends anything, and a closed question cannot be answered later (`decision.answer` accepts only a `PENDING` one). The thread says so.
- **Continue** moves `ENDED` or `COMPLETED` back to `ACTIVE`. Work that was canceled does not restart by itself. A pause that was in place when the project ended is still in place.

### 4.7 Canceling a step or a request: the reason and the real actor

`task.cancel` takes `params.reason`: 1 to 500 characters of plain text, never a secret. **A person must give it** (a request without one is refused with `400` and nothing is canceled); automation may leave it out and
keeps its fixed reason (the job contract is unchanged). The audit row of the cancellation records the real principal, not the word "human", and the reason. `TASK_CANCEL_REQUESTED` is written beside it and the Status
log tells it in plain words: who (a person, with the account's name when it is a plain name, or an automation principal) and why. A reader who may not read the work sees neither.

`request.cancel` works the same way: `params.reason` (1 to 500 characters, plain, never a secret) is required of a person and refused otherwise with the code `reason_required` (the words say "Say why you are canceling this request..." and name no field); the reason is the `reason` of the `REQUEST_CANCELLED` audit row, whose details say `by`, `name` and `reason_given`, and the Status log tells "{who} canceled a request. Reason: ...". A reader who may not open the request sees "Someone canceled a request." The intent is a person's; automation cancels a request it asked for through `job.cancel`, with no reason, and keeps the fixed one. Ending a work project cancels its unconfirmed requests with the reason "The work project was ended: ...".

### 4.8 Archive, unarchive, delete and recover a project (target: the project id)

<!-- example: work_project.archive -->
```json
{"envelope": {"intent_type": "work_project.archive", "target": "pj-0123456789abcdef", "params": {}},
 "result": {"work_project_id": "pj-0123456789abcdef", "state": "ARCHIVED", "message": "The project is archived. It is read-only now; unarchive it to work in it again."}}
```

<!-- example: work_project.unarchive -->
```json
{"envelope": {"intent_type": "work_project.unarchive", "target": "pj-0123456789abcdef", "params": {}},
 "result": {"work_project_id": "pj-0123456789abcdef", "state": "ACTIVE", "message": "The project is back in the state it had (active)."}}
```

<!-- example: work_project.delete -->
```json
{"envelope": {"intent_type": "work_project.delete", "target": "pj-0123456789abcdef", "params": {"confirm_name": "Documentation cleanup"}},
 "result": {"work_project_id": "pj-0123456789abcdef", "state": "DELETED", "purge_on": "2027-01-25T09:30:00+00:00",
            "message": "The project is deleted. Its owner can recover it until 2027-01-25T09:30:00+00:00; after that an administrator can purge it for good."}}
```

<!-- example: work_project.recover -->
```json
{"envelope": {"intent_type": "work_project.recover", "target": "pj-0123456789abcdef", "params": {}},
 "result": {"work_project_id": "pj-0123456789abcdef", "state": "ACTIVE", "message": "The project is recovered, in the state it had (active)."}}
```

- **No live work.** Archive and delete are refused unless the project has none: no request that has not ended, no step (task of its requests' plans) that has not ended, no `QUEUED` or `STARTED` instruction and no
  `PENDING` decision (in a project that already ended, the decisions are closed first; see below). The refusal says what is left, each count with its own plural, for example "This project still has work in progress (1 unfinished step, 2 queued or running instructions, 2 questions waiting for an
  answer), so it cannot be archived. End the project to stop them, then archive it. Nothing was changed." (delete says "then delete it"; for a project that has already ended it says to wait until the work
  finishes, because ending again would change nothing). The questions that still wait in an ended project do not block it: archive and delete close them first, in the same transaction, as "The project was
  archived after it ended" / "The project was deleted after it ended" (`decisions_superseded` in the result, present only when some were closed), and roll that back if live work still blocks. When ending would clear the blocking work, the refusal's
  `error` carries `"code": "live_work_end_clears"`; the sidebar's archive and delete windows key on it to offer "End project", and read themselves again afterward. Ending the project (section 4.6) is the way to stop
  its work, and it closes the questions too; a request file that cannot be read is not counted, because nothing can run from it.
- **Archived is read-only.** An archived project refuses, in the words "This project is archived. Unarchive it to continue.": linking and unlinking a repository, pause, resume, end, continue, a queued instruction, an
  answer to a decision and new work (`work.submit` into it). Rename, the member changes, unarchive and delete still work. No queued instruction of it starts (an instruction is started only in an `ACTIVE` project). No step of it is dispatched either: the dispatch selections skip a task of an archived or deleted project, and the one check every start goes through refuses it ("This task belongs to a work project that is archived, so no new step starts..."), even for a finished step a person sent back.
  The project list still lists it, with `state` `ARCHIVED`.
- **Unarchive and recover restore the state the project had** (`ENDED`, `COMPLETED`, `ACTIVE` or, for a project that was archived and then deleted, `ARCHIVED`), exactly; `closed_at` is never touched by either.
- **Delete needs the name.** `params.confirm_name` must equal the project's current name exactly (case and spaces count; nothing is trimmed or collapsed). A wrong name changes nothing. Delete sets `state` to `DELETED` and `deleted_at`.
- **A deleted project is not found** by anyone, the owner and administrators included, in every read (`404`, the same as a project that does not exist: the project, its thread, search, instructions and activity), and its owner and administrators find it only in the
  deleted list (section 5). Recover works until the **purge date**, `deleted_at` plus `retention_days` (90 unless set otherwise); after it, recover is refused: "This project is past its recovery date and is waiting to be
  purged, so it cannot be recovered." A project that was purged cannot be recovered.
- The digest of all four covers the project's state and name, so a stale decision is refused with `412`. The audit trail has `WORK_PROJECT_ARCHIVED`, `WORK_PROJECT_UNARCHIVED`, `WORK_PROJECT_DELETED` and
  `WORK_PROJECT_RECOVERED`, and the thread says so in plain words.

### 4.9 Purge (not an intent)

Nothing on the page or in the intents purges. After the purge date an administrator purges through the controller's cleanup (`forgecommand gc plan`, then `forgecommand gc apply --confirm` with the plan's digest), which has an optional class
`work_projects` that is **disabled by default** (see `docs/guides/administer-from-the-cli.md`). The plan lists, for each project past its date, its id, its purge date and how many rows of each table would go; it
never shows a name or message text. Applying the plan with its digest purges exactly those projects, each in one transaction, and refuses one that was recovered, changed or purged since the plan.

- **Removed:** every row of the project in `decisions` and `decision_events`, `project_instructions` and `project_instruction_events`, `project_messages`, `work_project_plans`, `work_project_requests`,
  `work_project_repositories`, `work_project_holds`, `work_project_events` and `work_project_member_events` (the project's and its members' event histories, which carry names and End reasons), and
  `work_project_members` (the owner row too). No row of the project remains in any work-project table but the tombstone and the purge ledger.
- **Kept:** the `work_projects` row as a *tombstone* (named "Purged project", state `DELETED`, `deleted_at` kept, so the audit trail still names an id that exists), and one `work_project_purges` row with the counts. Requests, tasks, attempts, commits and the audit log are **not** purged: they keep their own retention, and
  the request files still name the purged project (the linker leaves them alone). A purge writes one audit row (`WORK_PROJECT_PURGED`) with ids and numbers only.
- **The audit log keeps what it recorded.** A purge never touches it. For a work project that is the audit rows written while the project lived: ids (the project, its owner, members, repositories, instructions and decisions), roles and states, and, in an End, a pause or a resume, the reason the person gave (`reason` and `details.reason`, up to 500 characters), with the ids and outcomes of the items an End stopped; a rename row names the project only by its id and carries neither the old nor the new name, and no row carries the thread or an instruction's text. Anyone who must remove these too has to deal with the audit log under its own retention; the purge does not.
- **How the database allows it.** Migration 074 recreates each delete refusal of the tables above so that it holds unless an unfinished `work_project_purges` row exists for that project; that row can be created
  only for a project that is `DELETED` and past its date, and is finished in the same transaction. No other delete is allowed, and every update refusal is unchanged.
- **Backups.** A purge does not reach backups; see `docs/product/backup-recovery.md`.

| Intent | Scope | Role needed | Also needs |
|---|---|---|---|
| `work_project.rename` | `work:submit` | owner | |
| `work_project.member_set` | `work:submit` | owner | |
| `work_project.member_remove` | `work:submit` | owner | |
| `work_project.repository_link` | `work:submit` | collaborator | the actor may ask for work on that repository |
| `work_project.repository_unlink` | `work:submit` | collaborator | |
| `work_project.pause` | `work:submit` | collaborator | |
| `work_project.resume` | `work:submit` | collaborator | |
| `work_project.end` | `work:submit` | owner | the person may cancel each item under the repository rules |
| `work_project.continue` | `work:submit` | owner | |
| `work_project.archive` | `work:submit` | owner | the project has no live work |
| `work_project.unarchive` | `work:submit` | owner | |
| `work_project.delete` | `work:submit` | owner | the project has no live work; its current name typed |
| `work_project.recover` | `work:submit` | owner | the purge date has not passed |
| `project.instruction.queue` | `work:submit` | collaborator | |
| `project.instruction.withdraw` | `work:submit` | the author, or the owner | |
| `decision.answer` | `work:submit` | collaborator | the authority the chosen action needs today |
| `preference.set` | `read` | none (your own) | |

All except `preference.set` are a person's decisions: human principals only, and the precondition digest is required.

## 5. Reads

All need the `read` scope on the signed-in listener, answer `404` for what the reader may not know, and write nothing. Lists and pages are bounded.

<!-- read: /api/v1/work-projects -->
**`GET /api/v1/work-projects?limit=&offset=`** the reader's projects, most recent activity first (ties by id); `limit` default 50, at most 200. `paused` is true while a person has paused the project (apart from its `state`).
`member_count` is the number of members (a project with more than one is shown as "Shared"). Archived projects are listed (`state` `ARCHIVED`); deleted ones are not. `subject` says what the project was started on, or is
null when that was not recorded: `{"kind": "repository", "label": <repository id>}`, `{"kind": "new", "label": <the new project's name>}` or `{"kind": "group", "label": ...}`. For a group the label is the group's own only for a reader
who may see that group (an administrator, or a person who may ask for work across every repository in it, the rule of the start view's group list) and only while it is still the group the project was started on; for
every other reader, and for a group that was deleted or made again, the label is `A repository group`, with no id and no member.
```json
{"schema_version": "1.0", "has_more": false, "projector_unplaced": 0,
 "work_projects": [{"work_project_id": "pj-0123456789abcdef", "name": "Documentation cleanup", "state": "ACTIVE", "role": "owner", "paused": false, "member_count": 1, "pending_decisions": 1,
                    "latest_seq": 7, "updated_at": "2026-10-26T09:30:00+00:00", "created_at": "2026-10-26T09:00:00+00:00", "subject": {"kind": "repository", "label": "example/repository"}}]}
```

<!-- read: /api/v1/work-projects?state=deleted -->
**`GET /api/v1/work-projects?state=deleted`** (FC-32.1a) the deleted projects the reader may still recover: their own as owner, or every one for an administrator, newest deletion first. It is the only value of `state`; anything
else is `400`. Each carries `deleted_at`, `purge_on` (the last moment before which it can be recovered) and `recoverable`. A purged project's tombstone is not listed, and no other member sees a deleted project at all.
```json
{"schema_version": "1.0", "has_more": false, "projector_unplaced": 0,
 "work_projects": [{"work_project_id": "pj-0123456789abcdef", "name": "Documentation cleanup", "state": "DELETED", "role": "owner", "paused": false, "member_count": 1, "pending_decisions": 0,
                    "latest_seq": 7, "updated_at": "2026-10-26T09:30:00+00:00", "created_at": "2026-10-26T09:00:00+00:00", "subject": {"kind": "repository", "label": "example/repository"},
                    "deleted_at": "2026-10-27T09:30:00+00:00", "purge_on": "2027-01-25T09:30:00+00:00", "recoverable": true}]}
```

<!-- read: /api/v1/work-projects/{id} -->
**`GET /api/v1/work-projects/<id>`** one project with its members, linked repositories, requests (id and state), the request that is active now, the number of queued instructions, whether it is paused (`paused`, and `pause`
with the reason and the time, or null) and when it ended (`closed_at`, or null). Every member sees who else is a member: each entry of `members` has the `member_id`, the `role` and a `name` (the account's name, or the principal id).
```json
{"schema_version": "1.0",
 "work_project": {"work_project_id": "pj-0123456789abcdef", "name": "Documentation cleanup", "state": "ACTIVE", "role": "owner", "paused": false, "member_count": 1, "pending_decisions": 1, "latest_seq": 7,
                  "updated_at": "2026-10-26T09:30:00+00:00", "created_at": "2026-10-26T09:00:00+00:00", "subject": {"kind": "repository", "label": "example/repository"},
                  "members": [{"member_id": "member-alice", "role": "owner", "name": "Alice"}], "repositories": ["example/repository"],
                  "requests": [{"request_id": "rq-0123456789abcdef", "state": "PLAN_READY"}], "active_request_id": "rq-0123456789abcdef", "queued_instructions": 0,
                  "pause": null, "closed_at": null,
                  "shadow_pending": {"state": "known", "count": 0, "titles": [], "line": null}}}
```

In SHADOW mode only, `shadow_pending` says what a new request in the project would build on: approved work that is not yet published. `state` is `known` or `unknown` (an unreadable state is never shown as zero, and then `count` is null and `line` is a sentence saying so), `count` is the number of such items, `titles` lists their titles and `line` is the sentence the app shows, or null when there is nothing pending. Outside SHADOW mode the key is absent.

<!-- read: /api/v1/work-projects/{id}/messages -->
**`GET /api/v1/work-projects/<id>/messages?after=<seq>|before=<seq>&limit=`** a page of the thread, ascending by `seq`; at most 200; only one of `after` and `before`; neither gives the newest page.
`has_more` says whether more messages exist beyond the page in the direction it was read. `refs` carries typed references (`request`, `task`, `attempt`, `decision`, `direction`, `instruction`, and `stopped_step` = `yes` on the line of a step that waits for a person, where the dashboard shows the Retry and Cancel buttons).
```json
{"schema_version": "1.0", "work_project_id": "pj-0123456789abcdef", "first_seq": 1, "last_seq": 1, "latest_seq": 7, "has_more": true,
 "messages": [{"message_id": "m-0123456789abcdef", "seq": 1, "kind": "operator", "author": "person:member-alice", "model_text": false, "body": "Tidy the docs",
               "refs": {"request": "rq-0123456789abcdef"}, "created_at": "2026-10-26T09:00:00+00:00"}]}
```

<!-- read: /api/v1/work-projects/{id}/messages?around -->
**`GET /api/v1/work-projects/<id>/messages?around=<message id>&limit=`** the page that holds one message, for a link to it: the message with about half the page before it and half after, ascending by `seq`, in the same
row shape (at most 200, default 50; the page slides when the message is near either end). `around` excludes `after` and `before` (`400`). Only members read it, like every read here: a message of another project, or none,
is `404`, the same as a project the reader does not know. `has_more_before` and `has_more_after` say which directions go on.
```json
{"schema_version": "1.0", "work_project_id": "pj-0123456789abcdef", "around": "m-0123456789abcdef", "first_seq": 1, "last_seq": 1, "latest_seq": 7, "has_more": true, "has_more_before": false, "has_more_after": true,
 "messages": [{"message_id": "m-0123456789abcdef", "seq": 1, "kind": "operator", "author": "person:member-alice", "model_text": false, "body": "Tidy the docs",
               "refs": {"request": "rq-0123456789abcdef"}, "created_at": "2026-10-26T09:00:00+00:00"}]}
```

A **link to a message** is a path, not a fragment: `/work/pj-<16 hex>/m-<16 hex>` serves the same page as `/work` (it holds no data and grants nothing), and the page asks for the thread around that message. Every
other path deeper than `/work/<one segment>` is a JSON `404`, on the controller and in the proxy conformance check alike.

<!-- read: /api/v1/work-projects/{id}/messages/search -->
**`GET /api/v1/work-projects/<id>/messages/search?q=&limit=`** the newest messages whose body contains `q` (1 to 200 characters, plain text, ASCII case ignored), newest first, at most 50. Only the newest
20,000 messages are searched; `complete` is false when older ones were not looked at.
```json
{"schema_version": "1.0", "work_project_id": "pj-0123456789abcdef", "query": "docs", "latest_seq": 7, "complete": true,
 "messages": [{"message_id": "m-0123456789abcdef", "seq": 1, "kind": "operator", "author": "person:member-alice", "model_text": false, "body": "Tidy the docs",
               "refs": {"request": "rq-0123456789abcdef"}, "created_at": "2026-10-26T09:00:00+00:00"}]}
```

<!-- read: /api/v1/work-projects/{id}/instructions -->
**`GET /api/v1/work-projects/<id>/instructions`** the project's instructions in order, with their newest state and the files each holds (`attachments`, empty here; each entry is shaped as in section 14). A `QUEUED` instruction whose start hit a passing error also carries `start_problem` `{"words", "attempts", "next_try_at"}` (an optional field, absent otherwise; the schema version is unchanged): the controller tries again after a back-off. While an `instruction_refused` question is pending (section 8), every `QUEUED` entry of the project also carries `held_by` `{"decision_id", "words"}` (an additive field, absent otherwise): the instruction waits for a person's answer, and `words` is "Waiting: an earlier instruction could not be started. Answer the question in the thread."
```json
{"schema_version": "1.0", "work_project_id": "pj-0123456789abcdef",
 "instructions": [{"instruction_id": "in-0123456789abcdef", "position": 1, "text": "Then update the changelog.", "author_id": "member-alice", "state": "STARTED",
                   "reason_code": null, "request_id": "rq-0123456789abcdef", "created_at": "2026-10-26T09:10:00+00:00", "state_at": "2026-10-26T09:12:00+00:00",
                   "attachments": []}]}
```

<!-- read: /api/v1/work-projects/{id}/activity -->
**`GET /api/v1/work-projects/<id>/activity`** (FC-31.3) the agents working on the project's tasks right now, for the activity pill on the Work page. A read snapshot: it writes nothing, repairs nothing and starts nothing.
An **agent** is a worker that holds a live lease (`ACTIVE` or `SUSPENDED`) on a task of one of the project's requests whose attempt is still being handed out or run. `agent_key` is the worker id; `label` is the
worker id cleaned for display (a worker has no display name of its own, and no host name, address, path or credential is ever sent). Each task carries its title (the objective, cut to 120 characters), its attempt, when
the attempt started and `latest`, the newest activity event of the attempt as a sentence of at most 200 characters (redacted and cleaned again; `null` while the attempt has recorded nothing). A **state** is worked out from
stored records, never from what a worker says: `blocked` while the attempt has a pending question for a person, `waiting` while a person holds the task, a person paused the project, or the lease is suspended, and
`working` otherwise. An agent shows its most pressing task state (`blocked`, then `working`, then `waiting`). `summary` counts the listed agents by state. A task the reader may not read (D-033) adds one to `hidden_tasks`
and contributes nothing else: no id, title, worker, event or summary, and a worker that has only such tasks is not listed. At most 200 tasks are scanned and 50 agents listed; `truncated` is true when either limit was
reached. A non-member reads `404`, exactly like a missing project; the only option is `detail`.
```json
{"schema_version": "1.0", "work_project_id": "pj-0123456789abcdef",
 "agents": [{"agent_key": "worker-1", "label": "worker-1", "state": "working",
             "tasks": [{"task_id": "T1", "title": "Update the documentation", "state": "working", "attempt_id": "att-1", "started_at": "2026-10-27T10:00:00+00:00",
                        "latest": {"type": "file_changed", "at": "2026-10-27T10:00:02+00:00", "summary": "Changed a file: docs/guide.md"}}]}],
 "summary": {"agents": 1, "working": 1, "waiting": 0, "blocked": 0, "hidden_tasks": 0}, "truncated": false}
```

<!-- read: /api/v1/work-projects/{id}/activity?detail=1 -->
**`GET /api/v1/work-projects/<id>/activity?detail=1`** the same answer plus `detail`: for each listed attempt (by attempt id) its newest events, newest first, at most 10, each with its sequence number, kind, time and sentence. The
page asks for it only while the pill is open. `detail` takes only the value `1`; any other option or value is `400` in plain words.
```json
{"schema_version": "1.0", "work_project_id": "pj-0123456789abcdef",
 "agents": [{"agent_key": "worker-1", "label": "worker-1", "state": "working",
             "tasks": [{"task_id": "T1", "title": "Update the documentation", "state": "working", "attempt_id": "att-1", "started_at": "2026-10-27T10:00:00+00:00",
                        "latest": {"type": "file_changed", "at": "2026-10-27T10:00:02+00:00", "summary": "Changed a file: docs/guide.md"}}]}],
 "summary": {"agents": 1, "working": 1, "waiting": 0, "blocked": 0, "hidden_tasks": 0}, "truncated": false,
 "detail": {"att-1": [{"seq": 2, "type": "file_changed", "at": "2026-10-27T10:00:02+00:00", "summary": "Changed a file: docs/guide.md"},
                      {"seq": 1, "type": "message", "at": "2026-10-27T10:00:01+00:00", "summary": "Reading the documentation"}]}}
```

<!-- read: /api/v1/decisions -->
**`GET /api/v1/decisions?state=&work_project_id=&limit=&offset=`** the reader's decisions across their projects, newest first. `message_id` links to the thread message (`project/<id>#<message_id>`).
```json
{"schema_version": "1.0", "has_more": false,
 "decisions": [{"decision_id": "dc-0123456789abcdef", "work_project_id": "pj-0123456789abcdef", "source": "plan_confirmation", "source_ref": "wp-0123456789abcdef", "blocks": [],
                "prompt": "The plan for this request is ready. Confirm it to start the work, or discard it.",
                "recommended": {"label": "Confirm the plan", "action": "work.confirm", "description": "Starts the work as planned."},
                "alternative": {"label": "Discard the plan", "action": "work.discard", "description": "Discards the plan. Nothing is started."},
                "allows_text": true, "typed_answer": true, "state": "PENDING", "created_at": "2026-10-26T09:05:00+00:00", "state_at": "2026-10-26T09:05:00+00:00", "message_id": "m-0123456789abcdef"}]}
```

`typed_answer` (FC-33.4) says whether a written answer (`decision.answer` with `choice` `other`) may settle the decision: true only when `allows_text` is true **and** the source is on the controller's closed list
(`plan_confirmation`, `clarification`, `agent_question`; section 8). A question that grants something (`cloud_analysis`, `directory_access`) and any source this version does not know is `false`: it is answered
on its card only. With `work_project_id` in the query, each pending decision that has `typed_answer` true also carries `text_answer`: `{"allowed": true, "why": null}` or `{"allowed": false, "why": "<plain words>"}`,
the controller's judgment of whether **this reader** may answer it in words (the same judgment the answer itself gets: the role in the project and the authority the action needs today), so the message box can
say why it will send an instruction instead. It is not a grant: the answer is judged again when it is sent.

<!-- read: /api/v1/preferences -->
**`GET /api/v1/preferences`** the reader's own preferences with the defaults filled in; `versions` is 0 for a preference still at its default.
```json
{"schema_version": "1.0", "preferences": {"work.submit_default": "queue"}, "versions": {"work.submit_default": 0}, "defaults": {"work.submit_default": "queue"}}
```

Message reads use the primary key `(work_project_id, seq)`; a page of a 100,000-message thread takes a few milliseconds (`scripts/bench_project_messages.py`).

## 6. The thread: what the controller writes

One projector turns the controller's existing records into short fixed sentences, idempotently (each message has a `source_event`), in a bounded sweep (at most every 5 seconds, at most 500 rows of each source).
Rows that cannot be placed yet are tried again and, after 1,000 newer rows, skipped and counted (`projector_unplaced`). Quoted free text is redacted. Unknown event types are ignored.

<!-- mapping-table -->
| Source (`source_event`) | Kind | Sentence |
|---|---|---|
| `request:<id>:text` | operator | the request's own text |
| `direction:<id>` | operator | the direction's text (none for a direction that was a written answer to a question: that answer's own message below is its one record) |
| `project_event:<id>` (renamed) | controller | The project was renamed from "{old}" to "{new}". |
| `project_event:<id>` (ended) | controller | A person ended the work project. Its unfinished work was canceled, its queued instructions were withdrawn, and the work already produced is kept. Reason: {reason} |
| `project_event:<id>` (continued) | controller | A person continued the work project. It is active again; work that was canceled does not restart by itself. |
| `project_event:<id>` (archived) | controller | A person archived the project. It is read-only until it is unarchived. |
| `project_event:<id>` (unarchived) | controller | A person unarchived the project. It is back in the state it had. |
| `project_event:<id>` (deleted) | controller | A person deleted the project. Its owner can recover it until its purge date. |
| `project_event:<id>` (recovered) | controller | A person recovered the project. It is back in the state it had. |
| `repository_link:<link event id>` (joined) | controller | Repository {repository} joined the repository group this project follows, so it was linked to this project. |
| `repository_link:<link event id>` (left) | controller | Repository {repository} left the repository group this project follows, so it was unlinked from this project. |
| `group_gone:<created event>` | controller | The repository group this project was started on was deleted or replaced. The project keeps its repositories; link or unlink them by hand. |
| `group_links_capped` | controller | The repository group has more repositories than a project can link ({limit}), so some were not linked. Link the ones you need by hand. |
| `group_follow_backfill:<project id>` | controller | This project now follows the repository group it was started on: repositories that join the group are linked to it, and ones that leave it are unlinked if the group linked them. Links a person made stay as they are. |
| `project_hold:<id>` (pause) | controller | A person paused the work project. Nothing new of it starts until it is resumed; steps already running finish, and nothing is canceled. Reason: {reason} |
| `project_hold:<id>` (resume) | controller | A person resumed the work project. Its steps start again. A step held on its own stays held. Reason: {reason} |
| `audit` REQUEST_SORTED | controller | The request was sorted as work. / The request was sorted as a question. |
| REQUEST_SORT_UNAVAILABLE | controller | The controller could not tell whether this is a question or work, so you were asked to choose. |
| REQUEST_ANSWERED | controller | The question was answered. Nothing was created or changed. |
| REQUEST_ANSWER_FAILED | controller | The question could not be answered. |
| REQUEST_CANCELLED | controller | The request was canceled. |
| REQUEST_SWITCHED | controller | The request was switched to work. / The request was switched to a question. |
| REQUEST_CLOUD_ALLOWED | controller | Cloud planning and review were allowed for this request. |
| REQUEST_CLOUD_REVOKED | controller | Cloud use for this request was stopped. |
| REQUEST_ANALYSIS_SKIPPED | controller | Planning continues with the text that could be read here. Pictures, and documents that could not be read as text, were not analyzed and were not sent to the cloud. |
| REQUEST_CLARIFICATION_ANSWERED | controller | The planner's question was answered and the request is being planned again. |
| REQUEST_PLANNING_NOT_STARTED | controller | The request could not be sent to the planner because of an unexpected problem inside the controller. Planning did not start, so any words you sent for it did not reach the planner and were not used, and nothing was sent again. The request was stopped (marked failed). To try again, send the request, with your words, again as a new request in this project. |
| REQUEST_PLANNING_NOT_STARTED, when a plan was discarded | controller | the sentence above, then: The plan you were reviewing for it was discarded. |
| REQUEST_PLANNING_NOT_STARTED, a plan waiting to be confirmed could not be discarded | controller | the sentence above, then: A plan for this request is waiting to be confirmed and could not be discarded. Do not confirm it. Discard it under User attention required on the Work page (or with forgecommand attention), or leave it: a plan nobody confirms expires after 30 minutes. |
| REQUEST_PLANNING_NOT_STARTED, a plan still being made could not be stopped | controller | the sentence above, then: A plan for this request may still be being made, and the controller could not stop it. There is nothing to discard until it is ready. If it then appears under User attention required on the Work page as waiting to be confirmed, do not confirm it: discard it there, or leave it to expire after 30 minutes. |
| REQUEST_PLANNING_NOT_STARTED, a confirmed plan was found | controller | the sentence above, then: A plan for this request was already confirmed, so it cannot be discarded and its steps may have started. They are not listed on this request. Open the Agent Map, find its steps there, and stop the ones you do not want. |
| REQUEST_PLANNING_NOT_STARTED, plans could not be checked | controller | the sentence above, then: The controller could not check whether a plan was made for this request. Look under User attention required on the Work page for a plan waiting to be confirmed; do not confirm one you did not mean to keep, and discard it there. |
| REQUEST_CONFIRMED | controller | The plan was confirmed. |
| REQUEST_REPLANNED | controller | A corrected plan was requested because the confirmed plan could not run. |
| REQUEST_REPLAN_CONFIRMED | controller | The corrected plan was confirmed and the earlier unfinished steps were canceled. |
| TASK_STATE_CHANGED to RUNNING | event | A step started: {objective}. |
| to HUMAN_APPROVAL_REQUIRED or PUBLICATION_REVIEW_REQUIRED | event | A step is ready for your review: {objective}. |
| `TASK_APPROVED` (SHADOW mode, no direction) | event | Approved: {objective}. ForgeCommand is in SHADOW mode, so nothing was merged, pushed or published. |
| a direction (or queued instruction) sent with an approval | operator | Approved with direction: {direction} |
| an approval whose direction was not delivered | controller | A person approved a step ({objective}), but the direction sent with it was not delivered: {reason} The approval stands. |
| to ACCEPTED | event | A step finished and was accepted: {objective}. |
| to READY_FOR_MANUAL_PUBLICATION | event | A step was approved and is ready for you to publish: {objective}. |
| to FAILED | event | A step failed a controller check: {objective}. |
| to CANCELED | event | A step was canceled: {objective}. |
| to REWORK | event | A step needs another attempt: {objective}. |
| `RETRY_DECISION_RECORDED` with action FAIL, attempts spent (not a policy denial) | event | A step used up its retries and waits for you: {objective}. Retry it with direction or cancel it. |
| `RETRY_DECISION_RECORDED` with action FAIL, attempts left (not a policy denial) | event | A step stopped and waits for you (attempt {attempt} of {limit}): {objective}. Retry it with direction or cancel it. |
| `RETRY_DECISION_RECORDED` with action FAIL for a missing result, attempts left | event | The agent stopped without returning a result (attempt {attempt} of {limit}), so there is nothing to review: {objective}. Retry it with direction or cancel it. |
| `RETRY_DECISION_RECORDED` with action FAIL for a missing result, attempts spent | event | The agent stopped without returning a result and the step has no attempts left ({attempt} of {limit}), so there is nothing to review: {objective}. Retry it with direction or cancel it. |
| to REWORK, sent back by a person with a direction | event | Sent back with direction: {reason} (step: {objective}) |
| AGENT_QUESTION_ASKED (`question:<id>:asked`) | event (model text, author `agent:<task>`) | the agent's question |
| AGENT_QUESTION_ANSWERED (`question:<id>:answered`) | event | A person answered the agent's question: {answer} (none for an answer written to the question's decision: that answer's own message is its one record) |
| AGENT_QUESTION_EXPIRED or AGENT_QUESTION_ABANDONED (`question:<id>:undelivered`), only when a saved answer was never read by the agent | event | The agent stopped waiting before the answer arrived, so the answer was not used: {answer} If it still matters, send a direction. |
| `hold:<id>` (finish the step) | event | A step was put on hold; it stops when its current step finishes. Reason: {reason} |
| `hold:<id>` (interrupt) | event | A step was put on hold and its running attempt was interrupted. Reason: {reason} |
| `hold:<id>` (release) | event | A step was released from hold. Reason: {reason} |
| `review:<seq>` PASS | controller | Automated review passed a step. |
| `review:<seq>` REWORK | controller | Automated review found problems with a step, so it needs another attempt: {finding} |
| `review:<seq>` ESCALATE | controller | Automated review asked a person to decide on a step: {finding} |
| `instruction:<id>:queued` | operator | the instruction's text |
| `instruction:<id>:started` | controller | The next queued instruction started as a new request. |
| `instruction:<id>:applied` | controller | A queued instruction is done: its request ended as {state}. |
| `instruction:<id>:withdrawn` (by a person) | controller | A queued instruction was withdrawn. |
| ... (access lost) | controller | A queued instruction was withdrawn because the person who queued it no longer has the access it needs. Nothing was started. |
| ... (project not active) | controller | A queued instruction was withdrawn because the project is not active. Nothing was started. |
| ... (refused) | controller | A queued instruction was withdrawn because the controller refused to start it: {reason} Nothing was started. Queue it again to retry. |
| `decision:<id>:pending` | decision | the question with its labels (below) |
| `decision:<id>:pending` (`instruction_refused`) | decision | A queued instruction could not be started: {reason} The {n} instructions after it are waiting so they do not run without it. Continue with them, or withdraw them. (one waiting: The 1 instruction after it is waiting so it does not run without it. Continue with it, or withdraw it.) Options: Continue with the next instructions; Withdraw the waiting instructions. The queued row reads: Waiting: an earlier instruction could not be started. Answer the question in the thread. |
| `decision:<id>:applied` | decision_answer | Answered: {the chosen label, or the person's words} |
| `decision:<id>:applied` (the same words are already in the thread from a try of this answer that failed) | decision_answer | Answered with the words above. |
| `decision:<id>:superseded` | event | This question was closed another way, so it needs no answer. |
| `decision:<id>:superseded` (closed because planning could not be started) | event | This question was closed because planning could not be started. Anything you sent for it did not reach the planner and was not used. |
| `decision:<id>:superseded` (closed by ending the project) | event | This question was closed and needs no answer. The project was ended: {reason}. Nothing was allowed, answered or sent. |
| `decision:<id>:expired` | event | This question expired before anyone answered it. |

The four group rows are written by the follow step (section 9, item 11) in the same transaction as the link they describe, not read back from a source, and never name the group: a reader who may not see the
group is told only which repository was linked or unlinked, as the project's repository list already shows it.

## 7. Instructions

A queued instruction starts when its project is idle (no linked request outside an end state) and nothing earlier is waiting or running: one at a time for each project, in order. It starts as a new request in the
project through the same path as `work.submit`, with the person's role and the repository rules judged again at that moment (the project's single linked repository is the one used, if there is one). When that
request reaches an end state the instruction is `APPLIED`. If the start is refused (the person lost the role or the repository right, the project is not active, the request is refused) the instruction ends
`WITHDRAWN` with a reason code and a controller message in plain words; that refusal is final, and when a later instruction is still `QUEUED` (only for `refused` and `access_lost`, not when the project is ending) the same transaction creates an `instruction_refused` question: **the later instructions wait and the project is asked** (section 8). A passing error (a locked database, a full disk) is not a refusal: the instruction stays `QUEUED` at its place (later ones keep waiting), one `PROJECT_INSTRUCTION_START_DEFERRED` audit row is written for each failed try, the next try waits `min(30 s * 2^(attempt-1), 10 minutes)`, and the 6th failed try withdraws it as `refused` ("The controller could not start it after 6 tries (...)"; a person can queue it again). **Steering** needs nothing new: it is `request.direction` on the project's `active_request_id`. **While the project is paused no instruction starts** (they stay queued, in order, and start after the resume); ending the project
withdraws them.

## 8. Decisions

| Source | Mirrored from | Recommended | Alternative | Text |
|---|---|---|---|---|
| `plan_confirmation` | a plan waiting for confirmation | Confirm the plan (`work.confirm`) | Discard the plan (`work.discard`) | a direction, which plans again (never a confirmation) |
| `clarification` | the planner's questions to a request | none | none | the answer, sent as a direction (from the message box or the card) |
| `agent_question` | a live agent's question | none | none | the answer, sent to the agent (from the message box or the card) |
| `directory_access` | a member's or an agent's request to read a directory (section 13) | Allow read-only access | Do not allow | none: only Allow or Do not allow, and only the owner (or an administrator) may answer |
| `cloud_analysis` | a request that waits for a choice about attachments the controller cannot read (section 14) | Allow cloud access for this request (only when cloud reading can be offered) | Continue without image or document analysis | none: whoever may run `request.allow_cloud` for the request may answer |
| `instruction_refused` | a queued instruction that was refused for good (`refused` or `access_lost`) while later ones are still queued; created by the controller in the same transaction as the withdrawal, one for each refused instruction (`source_ref` is its id) | Continue with the next instructions (`instruction.continue`): needs the collaborator role | Withdraw the waiting instructions (`instruction.withdraw_waiting`): needs the right to withdraw every one of them (their author, or the owner) | none: a written message cannot move the queue |

The prompts are fixed: "The plan for this request is ready. Confirm it to start the work, or discard it."; "The planner needs more information before it can plan this request:" followed by its questions, one on
each line; "An agent working on a step asks:" followed by the question. The labels of the two options of a plan are "Confirm the plan" and "Discard the plan".

**`instruction_refused` (POSTM2-P12-04 part 2, migration 091).** The prompt is "A queued instruction could not be started: {reason} The {n} instructions after it are waiting so they do not run without it. Continue with them, or withdraw them." (one waiting: "The 1 instruction after it is waiting so it does not run without it. Continue with it, or withdraw it."). While it is `PENDING` the runner starts nothing in that project (new instructions queue behind the held ones; withdrawing single instructions, steering and `work.submit` are unaffected). Continue only lifts the hold: each instruction is judged again when it starts, and one that also fails is withdrawn and, if more follow, makes a new question. Withdraw withdraws every waiting instruction with reason code `withdrawn` and the answering person as actor, in the answer's transaction; when it is refused for a collaborator who did not queue all of them, the words are "Only the project owner can withdraw instructions other people queued. Withdraw your own from the list, or ask the owner." The precondition digest covers the decision and the ids of the instructions still queued, so a card read before one was queued or withdrawn is refused 412. The question is `SUPERSEDED` when no `QUEUED` instruction is left or the project is not active (ending it supersedes it with the others); it never expires. No new audit event type: `DECISION_CREATED`, `DECISION_APPLIED` and `DECISION_SETTLED` are its record.

**Option descriptions (FC-31.7a).** An option object is `{label, action, description?}`. A `plan_confirmation` or `cloud_analysis` decision created from this version carries `description`, one plain sentence of at most
240 characters; the whole object stays within 1,024 bytes. `description` is optional for clients: a row stored earlier, and every `directory_access` option, has none, and the read returns the stored object as it is.
The four sentences: `work.confirm` "Starts the work as planned."; `work.discard` "Discards the plan. Nothing is started."; `request.allow_cloud` "Allows cloud access for this request only: the request and its pictures may be sent
to a cloud route, with secrets removed from text first."; `request.continue_without_analysis` "Planning goes on with the text that could be read here. Nothing is sent to the cloud." The thread message, the answer
and the precondition digest do not use `description`.

When the underlying item is settled elsewhere (the old page, the command line, a time-out) the decision becomes `SUPERSEDED` or `EXPIRED` with no action. `decision.answer` runs the same internal function as the
existing intent (`work.confirm`, `work.discard`, `request.direction`, `request.answer_agent`), after judging the role in the project **and** the authority that action needs today. On success it writes `ANSWERED`
then `APPLIED` and a `decision_answer` message; on failure it writes nothing. Exactly once: a second answer, an answer to a settled decision, or a stale digest changes nothing.

**Answering in words (FC-33.4).** The card's *Other* and the project's message box send the same intent: `decision.answer` with `{"choice": "other", "text": "<the answer>"}`, bound to the decision's own
`precondition_digest`. A written answer settles only a source on the closed list (`plan_confirmation`, `clarification`, `agent_question`; the column `typed_answer` of the read above); any other source is refused
(422, "answered with one of its options on its card") and stays open, so a typed message can never allow cloud use, share a directory, confirm a plan or approve anything. On a plan the words are always a
direction that plans again; they cannot reach `work.confirm`. The words go to the work as data: the planner receives them as the last, labeled part of its clarification context (a planner question cannot
forge the line that opens it), and an agent receives one JSON object `{"question_id", "answer", "notice"}` whose notice says the answer is advice only and changes no scope, check or permission. The thread
shows the question once and the answer once ("Answered: ..."); the direction or reply the answer made is not repeated beside it. Same key and identical request: the original result is returned first, before any
digest check; same key with other words: 409; a new key with a stale digest: 412. An answer recorded but not yet submitted to the planner (the earlier work had finished) is the same answer when it is sent again:
no second direction is added. If a try ran the action (a direction, a reply to an agent) and failed before the answer was recorded, sending it again
runs nothing again: the question is settled with the first words, and different words are refused in plain words (the earlier answer was applied and the question is closed). A clarification on a confirmed request whose
step has ended can never be applied, so it expires (`EXPIRED`) when the controller sees the step has ended; an unknown step keeps it open.

## 9. Scope decisions

1. Existing requests get **one work project each**, owned by the asker, with the request's repository (or its group's) linked with source `backfill`; one project per repository would mix different people's talk.
2. Repository links are **recorded, not enforced**: `request_authority` stays the rule for what a request may act on. Enforcing "a request in a project acts only on its linked repositories" is a later package.
3. Search is a bounded, escaped `LIKE`. A full-text index is a later, derived addition that will not change this API.
4. Lifecycle states beyond `ACTIVE` are in the schema. End and Continue use `ENDED`; archive and delete (FC-32.1a) use `ARCHIVED` and `DELETED`; nothing sets `COMPLETED` yet.
5. Membership is enforced for the project intents and reads. Sharing is on the page (FC-32.1a): the owner adds a person by the exact name or id of their account and sets a role; every member sees the member list. No
   account list or search is offered anywhere.
6. Decision sources are plans, clarifications and live agent questions. Rejections and controller policy questions come later.
7. No model is called anywhere here: names, messages and options are deterministic.
8. A pause is a ledger of its own (`work_project_holds`) and never a project state, so it never mixes with the hold on one task, and a project can be paused and ended at the same time without either hiding the other.
9. Rejecting a step stays a direction (`changeset.reject` and `task.reject` send the step back to rework with the person's words); it is not a cancel and creates no decision. A rejection decision is a later package.
10. Purge is a hard purge, authorized twice: the person deleted the project and the recovery period ran out, and an administrator confirmed the cleanup plan that names it (section 4.9). It is the only thing that deletes a
    work project's rows, it never touches requests, tasks, attempts, commits or the audit log, and the page offers none.

11. **A group project's links follow the group (FC-32.1b).** A projector step compares the current members of the group a project was started on with the project's links. A repository now in the group that the
    project does not have is linked (source `request`, actor `group:<group id>`) unless a person unlinked it; one the group's own earlier step unlinked is linked again when the group takes it back. A repository no
    longer in the group is unlinked (source `request`, actor `group:<group id>`) only when the group made that link: a link a person made, and a link made for a later request, stay. The links a group request makes when
    its plan is confirmed carry the same actor, which is how the step knows them; links made before schema 75 do not, and a project that has no link made for its group is not followed (its links are never removed
    by the group). When the group is deleted or made again (its `CREATED` event is another), the project stops following, nothing is unlinked, and the thread says so once. At most 50 repositories are linked; when
    the group has more, the thread says so once. Only `ACTIVE`, `COMPLETED` and `ENDED` projects are followed (an archived project catches up when it is unarchived). The step is idempotent and bounded (100 projects and
    100 link changes in a pass), a link is a record and gives nobody access (item 2), and running work keeps the members it was planned for (`work_sets`), exactly as before; a confirmation still refuses a changed group.
12. **Personal sidebar folders (FC-32.1b)** are presentation, not a project property: one document for each person in `ui_layouts` (page `sidebar-folders`, section 12). They grant nothing and a project is not changed by being filed.

## 10. Limits

| Limit | Value |
|---|---|
| Project name | 1 to 120 characters (generated names at most 80) |
| Members of a project | 100 |
| Linked repositories | 50 |
| Group-follow step | 100 projects and 100 link changes in a pass |
| Subject recording | 50 projects looked at in a pass |
| Directories shared with a project | 8 live at a time; a path of at most 400 bytes; a reason of at most 500 characters |
| Sidebar folders | 30 folders; 200 projects in a folder and 2,000 in all; a name of 1 to 60 characters |
| Queued instructions in a project | 50 |
| Instruction text | 20,000 characters (whatever their size in bytes: the intent may carry the larger body, like a direction) |
| Answer in words (`decision.answer`, `choice` `other`) | 8,000 characters (an agent's reply is held to 8,000 bytes; the intent may carry the larger body); a secret-looking answer, a control character and an empty answer are refused before anything is stored |
| Message page | 200 (default 50) |
| Search results | 50; query 200 characters; window 20,000 messages |
| Project list page | 200 (default 50) |
| Activity read | 200 tasks scanned, 50 agents listed, 10 detail events for each attempt, 200 characters for each sentence |
| Projector pass | 500 rows of each source; 200 request files linked; 5 seconds apart |
| Unplaced skip distance | 1,000 rows |
| Retention (default, days) | 90 |
| Purge | only after `deleted_at` plus the retention days, only by the cleanup class `work_projects` (disabled by default) |

## 11. What later packages add

Marking a project `COMPLETED` automatically; changing a project's subject after it is set; a request in a project acting only on its linked repositories, with a confirmation decision when a
repository is named in writing; rejection and policy decisions; the search index. Each adds to this contract without changing what is written here.

## 12. Personal sidebar folders (FC-32.1b)

A person can keep their projects in folders in the sidebar. The folders are one document for each person, kept with the saved layouts (`ui_layouts`, page `sidebar-folders`, project empty), read with
`GET /api/v1/ui-layouts?page=sidebar-folders` and saved with the intents `ui.layout.save` and `ui.layout.reset` (target `sidebar-folders`; people only; the owner is always who is signed in; see `docs/guides/project-controls.md`).

<!-- ui-layout-folders -->
```json
{"schema_version": "1.0", "page": "sidebar-folders", "project": null, "version": 3, "updated_at": "2026-10-27T09:30:00+00:00",
 "folders": [{"id": "f-0123abcd", "name": "Release notes", "open": true, "projects": ["pj-0123456789abcdef"]}]}
```

A save sends `folders` (the whole list, in the order to show) and `expected_version` (the version last read, 0 when nothing is saved); a stale version is `409` ("Your folders changed in another window; they were
reloaded."). A folder has an `id` of `f-` and 8 lowercase hex digits, a `name` of 1 to 60 characters on one line, `open` (true or false) and `projects` (work project ids). At most 30 folders, 200 projects in a
folder and 2,000 in all, and a project is in at most one folder. The document may also carry one optional top-level key, `projects_open` (true or false; absent means open): whether the person left "Your projects" open in the sidebar (FC-32.1d). A save may send it beside `folders`; a value that is not true or false is `400` ("projects_open must be true or false...") and any other unknown parameter is refused as before; a save that leaves it out keeps the stored value, and a read returns it only once it was saved.

Folders grant nothing and confirm nothing. A read leaves out every project the reader cannot read now (missing, purged, deleted, or no longer shared), so a folder never shows that a project exists; a save that names
one is refused with the same words whether the project does not exist or is not shared (`400`: "One of the projects in your folders is not known to you, so the folders were not saved. Reload the page and file the
project again."). An **archived** project can be taken out of a folder but not filed: a save that adds an archived project that is not already in the person's stored folders is refused with `400` ("An archived project can be taken out of a folder, but not filed. Unarchive it first. Nothing was changed."); one that is already filed stays savable, and removing it is always allowed. A project the person cannot read is judged first, so it is still "not known", whatever its state. Nobody can read another person's folders. Filing a project changes nothing about the project.

## 13. Directory grants (FC-32.2)

The owner of a work project can let its agents **read** a directory on the machine the controller runs on. Nothing here writes, widens a write scope, or reaches another machine.

**What a grant is.** A grant is a row of `project_path_grants`: a validated absolute path, the root it lies in, the `directory_access` decision that allowed it, who allowed it and when, and, if it was withdrawn, who
revoked it, when and why. It is always **read-only** and always **recursive** (the directory and everything under it); neither is a setting. A project has at most 8 live grants, the same path is live at most once, and
an archived or deleted project accepts no new one (its grants stay recorded). Agents see a granted directory only at `/grants/1` to `/grants/8`, in grant order; that name is chosen by the controller.

**Roots.** Only a directory inside a root named in the host's `controller.json` (`directory_grant_roots`, a list, empty by default) can be granted. The web page, a settings import and an agent cannot set it; an
administrator sees it, read-only, on the capability read (`GET /api/v1/capabilities/deployment`, section `directory_grants`). With no root, no request is accepted at all. See `docs/operations/README.md` for how to choose roots.

**Asking.** A request is never made because a path was mentioned. Two ways exist:

- a member with the collaborator role sends the intent `work_project.directory_request` (target: the project id; params `path`, optional `why` of at most 500 characters);
- an agent adds `"directory": "<absolute path>"` and `"why": "<up to 500 characters>"` (together) to the question it writes to the live-question endpoint. The question is recorded as usual, and the request follows it.

The controller checks the path **before** any decision exists: it must be absolute and plain (no `.` or `..`), inside a configured root, reached without a symbolic link in any component (the controller opens it one
component at a time with `O_NOFOLLOW`), an existing directory, not already allowed or waiting, not inside a directory already allowed, and the project must have room. An invalid request gets an answer in plain words and
creates nothing (not a decision, not an audit row beyond the refused intent). A valid one creates a decision with the source `directory_access`: the prompt reads "<an agent or the person> asks to read <path> and everything under it,
read-only. Agents of this project will be able to read these files." followed by the reason when one was given; the recommended option is "Allow read-only access" (its object also carries `action: directory.allow`,
the `path` and the `origin`, `person` or `agent`), the alternative is "Do not allow", and no answer in words is taken. Nothing is shared yet.

**Allowing.** The answer is `decision.answer` with `choice` `recommended` (allow) or `alternative` (decline). **Only the project's owner, an administrator or the workstation** may answer a `directory_access` decision
(a collaborator sees the card and the reason it is read-only for them; a viewer cannot answer anything). Allowing writes the grant row and the decision's `ANSWERED` and `APPLIED` events **in one transaction**, after the path
is checked again inside it (roots, links, directory, duplicates, limit, project state): if any of that fails nothing is written and the question stays pending. The answer is bound to a precondition digest that includes
the project's live grants and the roots, so an answer prepared before either changed is refused with `412`.

**Name and remote use (schema 95).** An Allow may carry three more params. `grant_name` is the folder's name: 1 to 60 characters with no control, format or separator characters, and not the name of another live grant of
the project (compared without case). Without it the grant gets the folder's last path component, with `-2`, `-3` and so on after it when that name is taken. A pending `directory_access` item in the decisions list
carries that default as `default_name`. `remote_ok` (true or false, default false) records the person's consent that a managed machine may use a read-only copy of the folder, and the grant keeps who gave it and when
(`remote_ok_by`, `remote_ok_at`). `require_memory` (default false) asks that the copy be kept in memory only, and is refused unless `remote_ok` is true. All three are refused on a decline and on any other kind of
question. None of them can change after the grant is written, and grants made before schema 95 have no name and `remote_ok` false. A folder approved for remote use goes as a read-only copy to a managed machine
that reports folders. A step with a folder that is not approved still stops when it would run on another machine, and the stop reason names the folder by its name when it has one.

```json
{"intent_type": "decision.answer", "target": "dc-0123456789abcdef", "params": {"choice": "recommended", "grant_name": "reference-data", "remote_ok": true, "require_memory": false}}
```

**Revoking.** `work_project.directory_revoke` (target: the project id; params `grant_id`, optional `reason`) is for the owner, an administrator or the workstation. It records the revoke once. **Steps already running keep
reading the directory until they finish; the next step will not have it.** A revoked grant is not frozen into a new step, and a step prepared before the revoke is refused at dispatch and prepared again.

**What a step gets.** When a step's packet is made, the project's live grants are frozen into it (`directory_grants`: a list of `{grant_id, path, mount, name, remote_ok, require_memory}`; a packet made before schema 95 has only the first three, and is still read). Before anything is claimed, the dispatcher checks every one again
(still live and still this project's, the root still configured, the path still a directory without a link) and records the device and inode it saw. The supervisor, immediately before it starts the sandbox, opens each
directory itself and compares those numbers; a difference or a link stops the start, and the attempt fails with a plain reason. The sandbox is given the **open descriptor** (`--ro-bind-fd`), never a path. The agent's
terminal commands get the same read-only mounts; the controller's own checks never do. The agent's file read is also served from a granted directory (no link followed, regular text files only); every write under `/grants`
is refused. A step that would run on another machine goes with a read-only copy of each folder. Two checks come before the claim. When a machine here can still take the step, the choice skips any machine that does not report folders, and skips one that does not keep copies in memory when a folder may only be copied into memory. A folder that is not approved for remote use keeps the step on this machine: it waits for one here, or, when none can take it, stops as BLOCKED before anything is claimed or sent. The other stops come at the copy step, after the attempt is claimed and while it is DISPATCHING: the machine does not report folders, a memory-only folder meets a machine that does not keep copies in memory, or the step is over a limit. The step then stops as BLOCKED and the attempt is canceled. No lease, worktree or capacity claim was made and nothing was staged or sent. A step in the pane-based runtime, in an environment preview, or with a sandbox program that cannot mount a descriptor also stops as BLOCKED. The card says where the step would run and which shared folder it needs, and says to run the step on this machine or ask the
project's owner to revoke the folder. The agent is told, in its instructions, which `/grants/<n>` is which directory.

**Reads.**

<!-- grants-read: /api/v1/work-projects/{id}/grants -->
**`GET /api/v1/work-projects/pj-.../grants`** (members): the live grants in mount order and the revoked ones, newest first (`granted_by` and `revoked_by` are the person's account name, "the workstation" for the local operator, or the automation principal's own name). `available` is false, with a reason in `unavailable_reason`, when the host allows no directory.

```json
{"schema_version": "1.0", "work_project_id": "pj-0123456789abcdef", "available": true, "limit": 8, "read_only": true,
 "note": "Agents of this project can read these directories and everything under them, read-only.", "unavailable_reason": null,
 "live": [{"grant_id": "dg-0123456789abcdef", "path": "/srv/example/data", "state": "live", "granted_by": "Alice", "granted_at": "2026-10-28T09:00:00+00:00", "decision_id": "dc-0123456789abcdef",
           "revoked_at": null, "revoked_by": null, "revoke_reason": null, "name": "data", "remote_ok": false, "remote_ok_by": null, "remote_ok_at": null, "require_memory": false,
           "copies": []}],
 "revoked": []}
```

Each grant's `copies` lists the copies of its folder that a managed machine may still hold: `machine` (the machine ID), `machine_name` (the machine's display name, or its ID when it has none), `job_id` and `manifest_digest` (which name the copy for `work_project.directory_copy_write_off`), `state` (`SENT`, `UNCONFIRMED` or `WRITTEN_OFF`), `files`, `bytes`, `storage` (`memory`, `disk` or null until the machine says), `storage_expected`, `storage_differs`, `present` and `reported_state`. `present` is true once any machine report has listed the copy and stays true after a later report stops listing it, because only a removal confirmation proves a copy gone. `reported_state` is the machine's own word for the copy, `live`, `held` or `removing`, or null when no report has listed it; a client shows fixed words for the values it knows and ignores any other. Both are read only. A copy leaves the list once the machine confirms it removed it.

The per-step capability read (`GET /api/v1/tasks/<id>/capabilities`) lists the frozen grants of the step's latest attempt as `directory_grants`.

**The two intents.**

<!-- grants-example: work_project.directory_request -->
```json
{"envelope": {"intent_type": "work_project.directory_request", "target": "pj-0123456789abcdef", "params": {"path": "/srv/example/data", "why": "The examples are there"}},
 "result": {"decision_id": "dc-0123456789abcdef", "path": "/srv/example/data", "state": "PENDING", "message": "Asked. Nothing is shared until the project's owner allows it. Steps that start after that can read it, read-only."}}
```

<!-- grants-example: work_project.directory_revoke -->
```json
{"envelope": {"intent_type": "work_project.directory_revoke", "target": "pj-0123456789abcdef", "params": {"grant_id": "dg-0123456789abcdef", "reason": "No longer needed"}},
 "result": {"grant_id": "dg-0123456789abcdef", "state": "revoked", "work_project_id": "pj-0123456789abcdef", "message": "Revoked. Steps already running keep reading it until they finish; the next step will not have it."}}
```

Roles: `work_project.directory_request` needs the collaborator role (the edit level); `work_project.directory_revoke` and the answer to a `directory_access` decision need the owner (the approve level), an administrator or the
workstation. Both intents are human only, carry an idempotency key, and are bound to the project's state and live grants.

## 14. Attachments on messages (FC-32.3, migration 077)

**What can be attached.** A message to a project (an instruction, a direction, or the text of a request) can carry files: text, Markdown, CSV, JSON, PDF and word-processor (`.docx`) files, and PNG, JPEG, WebP and GIF
pictures; 10 MB a file, 20 files and 25 MB for one message. A file is uploaded first (`POST /api/v1/documents`, the raw body is the file and the header `X-ForgeCommand-Document-Name` its name), then named in
`document_ids` (and `send_anyway` for a file whose secret scan had findings) of `project.instruction.queue`, `request.direction` or `work.submit`. They are judged exactly as `request.direction` judges them: the
person's own waiting upload, not yet attached, within the limits, all or none. `project.instruction.queue` keeps them in `project_instruction_documents` in the same transaction as the instruction, and a queued
instruction's files are not swept after 24 hours while it waits. When the instruction starts, its request gets them through the same attach path as any request; when it is withdrawn they go back to the normal
24-hour sweep. A file that is no longer available at the start withdraws the instruction with a plain reason.

**What reads them.** Text, Markdown, CSV and JSON are read as they are. The text of a PDF and of a `.docx` is read by a program in a sandbox with no network (never in the controller process), and at most 2 MB of text is kept from each file (the rest is cut, and the file says so); a hostile `.docx`
(a decompression bomb, too many parts, a part named outside the document, a document-type or entity declaration, macros, encryption, a text part that is not UTF-8) is refused at upload in plain words and
nothing is stored. A file whose text cannot be read stays attached with the reason ("Could not be read as text (...)"). Workers get every file as a read-only reference file; the planner gets the text.

**The `cloud_analysis` decision.** Before planning starts, when the request has pictures or documents whose text could not be read here, cloud use is not already allowed for the request and no allowlisted route is
marked `local: true` and takes images (`config/adapters.json`), the request waits (state `NEEDS_ANALYSIS_CHOICE`, nothing is planned and nothing is sent) and the next projector pass creates one decision for it, once.
The prompt starts "No local image or document analysis is available for this request." **Allow cloud access for this request** runs `request.allow_cloud` (the explicit, per-request consent) and planning goes on.
**Continue without image or document analysis** plans with the parsed text only; nothing is sent to the cloud, and the thread says "Planning continues with the text that could be read here. Pictures, and documents
that could not be read as text, were not analyzed and were not sent to the cloud." Under the air-gapped lock, with cloud connections off, or with no cloud route set up, only Continue is offered, with the reason in
the prompt; a lock engaged while the question is pending refuses Allow when it is answered. Whoever may run `request.allow_cloud` for the request may answer either way; the answer is `decision.answer`
(human only, idempotency key, bound to the request's cloud receipts and the settings state: a stale digest is `412`). An automation job's request never waits.

**Reading a thread.** A message that carries files has `attachments` in the message page and in the instruction list: for each file `document_id`, `name`, `media_type`, `size_bytes`, `kind`, `parse`
(`plain`, `read`, `unread` or `picture`), `parse_words`, `removed` and `download`. No content, digest or path.

**Downloads.** `GET /api/v1/documents/<id>` answers `200` for a member of the project (viewer and up), an administrator and the workstation (and, as before, for a reader of the request), with
`Content-Disposition: attachment`, `Content-Type: application/octet-stream`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox` and `Cache-Control: no-store`; never inline. Anyone else, a blocked
account, a removed document and a purged one get the same `404` "not known".

**Retention and purge.** A document follows its request. The purge of a project (FC-32.1a) removes the rows of `project_instruction_documents`, marks the project's attached documents removed, deletes the uploads its
instructions held that were never attached, and deletes the stored files no live row uses. A backup made by this release holds the `documents/` folder; one made by an older release does not (see the backup guide).

## 15. Approve with direction, task names, links from Status (FC-33.2, migration 078)

**Approve with direction.** `task.approve` and `changeset.approve` take optional `directions` (see the access guide). The thread gets one message of kind `operator`, "Approved with direction: {text}", with `refs.request`,
`refs.task` and (`refs.direction` or `refs.instruction`); it is written in the same transaction as the direction (or the queued instruction), under that record's own source event, so the projector's later pass writes nothing
more. A SHADOW approval writes `TASK_APPROVED`; the projector now says it once ("Approved: {name}. ... SHADOW mode ...") unless the approval carries a direction (then the direction's message tells it). When the words cannot be
delivered after authority passed, one controller message says so and that the approval stands.

**Task names.** `tasks.display_name` is the plan step's title, else the objective's first line (trimmed, 120 characters), unique within a work project ("Title", "Title (2)", ...), claimed in `task_name_allocations`
inside the transaction that creates the task. The thread, the Agent Map labels, the plan view, the request and review pages (`title`) and the Status rows (`display_name`, `task_name`) show it. Pages do not print the raw
task id beside a name; on the review page it is under the task's Technical details (D-126). Names are always text.

**Links.** A Status row (active work, local integration, publications), a Recent events line and a cancellation-log line carry `thread_link` = `/work/<pj>/<m>` (the newest thread message whose `refs.task` is the task) only
for a reader of that work project; the review link stays as a second link. The page follows a path only if it matches exactly `/work/pj-<16 hex>/m-<16 hex>` (as well as the two it already followed). The "waiting for your
decision" count leads to the newest pending decision's message, else to the Work page.

**Endpoint holds (FC-43c1, migration 081).** Work in a project is not sent to an inference endpoint that is on hold. `endpoint_holds` has one row per endpoint that has ever been held (the current state, set by the change watch, an attempt's end check or a person); `endpoint_hold_events` is its append-only history; `attempt_end_checks` has one row per attempt, settled once to `MATCH`, `CHANGED` or `UNCONFIRMED`. Only digests and plain codes are kept. A hold stops new dispatch to that endpoint only: it does not stop running work or write configuration.
