# Backup, Restore, Retention, and Recovery

Backup/recovery is a supported operator workflow, not emergency improvisation.

## Control-plane backup scope

Account for applicable:

- SQLite/controller database;
- configuration;
- machine registry;
- repository registry;
- policies/profiles;
- migration/version metadata;
- audit/verification evidence according to retention;
- artifact metadata;
- skill packages (`<runtime>/skills/`): the skill and tool-server entries are in the controller's settings and come with the database backup, but the package files come with it too, as do the request records and the files attached to requests. A backup made by an older release lacks those three folders, so copy them by hand (private, mode 0700) alongside the settings export.

Git repositories remain governed by Git/repository backup policy and should not be duplicated unnecessarily just because ForgeCommand references them.

## Secrets

Do not casually dump plaintext secrets into backups.

Prefer secret references, established encrypted stores, and explicit documentation of external secret dependencies.

If restore requires secrets intentionally omitted from backup, report that clearly.

## Backup

Backups should provide:

- integrity verification;
- timestamps/version metadata;
- predictable destinations;
- visible success/failure;
- automation support.

## Restore

Conceptual flow:

```text
validate backup
→ verify version compatibility
→ restore durable state
→ validate migrations
→ reconcile repositories/machines
→ health check
```

Support restore to a replacement host where practical.

Provide non-destructive validation/check mode where practical.

Backup is not accepted until restore is tested.

## Retention

Define lifecycle policy for:

- task/result packets;
- structured events;
- transcripts where justified;
- patches/Git bundles;
- worktrees;
- temporary branches;
- verification/review evidence;
- build artifacts;
- controller backups;
- deleted work projects.

Cleanup is driven by durable state and must never delete the only recoverable result.

### Deleted work projects

A person who deletes a work project (the page, or the `work_project.delete` intent) can recover it for 90 days (`retention_days` of the project; 90 unless it was set otherwise). Nothing is removed in that time. After
the purge date an administrator may purge it for good with the cleanup (`forgecommand gc plan`, then `forgecommand gc apply --confirm` with the plan's digest), through the retention class `work_projects`, which is **disabled
until the operator enables it** in `config/retention-policy.json`. The page offers no purge.

- **What a purge removes:** the project's thread, queued instructions, decisions, repository and request links, plan links, pause history, member rows and the project's and its members' event histories (which carry its names and End reasons). **What it keeps:** a row that names the id ("Purged project") and a ledger row with the number of rows removed. Requests, tasks, attempts and commits are never purged by it; they keep their own retention.
- **The audit log is not purged.** It keeps the audit rows written while the project lived: ids (the project, its owner, members, repositories, instructions and decisions), roles and states, and, in an End, a pause or a resume, the reason the person gave (`reason` and `details.reason`, up to 500 characters), with the ids and outcomes of the items an End stopped; a rename row names the project only by its id and carries neither the old nor the new name, and no row carries the thread or an instruction's text. These stay for as long as the audit log is kept.
- **Backups.** A purge removes rows from the live database only. **A backup taken before the purge still holds the project, its thread and its members until that backup ages out** (the cleanup keeps the newest verified
  backup and the current pre-upgrade backup, and removes older ones only when the backup class is enabled). If a purge is meant to remove a project's content everywhere, remove or age out the backups that predate it too.
- **Restoring an older backup brings a purged project back**, with its thread, as it was when the backup was taken; its ledger row is not in that backup, so it can be purged again. Restoring a backup taken after the
  purge keeps it purged.
- **Recovering before the date** needs no backup: the owner recovers the project from the page. After the purge, the only copy is a backup.

## Recovery scenarios

Handle:

- controller crash;
- host reboot;
- remote machine loss;
- unreachable worker;
- stale lease;
- partial artifact transfer;
- partial integration;
- partial publication.

### Rolling back schema 62 (plan templates, FC-21.1)

Migration 062 adds two tables, `plan_templates` and `plan_template_events`, the append-only ledger of confirmed plan templates. No existing table is touched and no stored row changes. The upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schema 62. Run the previous release and restore the pre-upgrade backup (`forgecommand backup verify`, then restore). Confirmed templates made after the upgrade are not in that backup: an automation principal that relied on one can submit nothing under it until a person confirms it again after the release is installed again.
- **A backup taken after the upgrade holds the templates.** They are part of the control-plane backup like the token ledger, and a restore brings them back exactly, including revocations.
- **The ledger is authority, not a setting.** A settings export does not carry it, and a settings import never creates a template.

### Rolling back schema 63 (jobs, FC-21.2)

Migration 063 adds two tables, `external_jobs` and `external_job_events`, the append-only ledger of jobs. No existing table is touched and no stored row changes. The upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schema 63. Run the previous release and restore the pre-upgrade backup. Jobs submitted after the upgrade are not in that backup; their requests, plans and tasks are separate records, and a client that held a job id reads it as unknown after the restore.
- **A backup taken after the upgrade holds the jobs and their events.** They are part of the control-plane database backup, and a restore brings them back exactly. A job's status and result are derived from the request files, the plan and the task rows, so restore them together.

### Rolling back schema 70 (job-completion callbacks, FC-28)

Migration 070 adds `job_callback_registrations`, `job_callback_secrets`, `job_callbacks` and `job_callback_deliveries`. No existing table is touched and no stored row changes. The upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schema 70. Run the previous release and restore the pre-upgrade backup. Registrations, secrets and notices made after the upgrade are not in that backup: a caller that relied on callbacks reads its jobs by polling, which always works.
- **A backup taken after the upgrade holds the four tables.** The signing secrets in it are sealed under the controller key, which is never in a backup, so a database restored on another machine cannot unseal them: enable callbacks again there (`forgecommand principal callback enable`, which prints a new secret to give the receiver). The address of each callback is sealed the same way, so a notice still waiting for a job's callback when the database is restored on another machine ends `refused` (`no_secret`) and is not sent; the caller polls. On the same machine, a notice that was waiting at the time of the backup is sent again after a restore (delivery is at least once; a receiver ignores a repeat by its delivery id).

### Rolling back schemas 71 and 72 (work projects, instructions and decisions, FC-30)

Migration 071 adds `work_projects`, `work_project_events`, `work_project_members`, `work_project_member_events`, `work_project_repositories`, `work_project_requests`, `work_project_plans`, `project_messages` and `project_projector_cursors`; migration 072 adds `project_instructions`, `project_instruction_events`, `decisions`, `decision_events` and `account_preferences`. No existing table is touched and no stored row changes. Each upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schemas 71 and 72. Run the previous release and restore the pre-upgrade backup. Projects, members, links, queued instructions, decisions, preferences and the messages of every conversation made after the upgrade are not in that backup. Requests are separate files and are not lost; a request file written after the upgrade carries extra fields (`work_project_id`, and `instruction_id` for a request started from the queue) that the older release ignores. An instruction that was queued but not yet started is lost with the restore: queue it again.
- **A backup taken after the upgrade holds the fourteen tables.** The messages are a projection of records that stay in the database (the audit trail, directions, holds, reviews and the event tables), so they can be rebuilt, but a person's rename, the roles they gave, the queue and the preferences exist only in these tables: restore them together with the rest of the database.

### Rolling back schema 73 (pausing a work project, FC-31.2)

Migration 073 adds `work_project_holds`. No existing table is touched and no stored row changes. The upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schema 73. Run the previous release and restore the pre-upgrade backup. Pauses and resumes made after the upgrade are not in that backup, so a work project that was paused when you restored is running again; look at the projects that matter and pause them again. Ending and continuing a project change only its state and are not in the backup either.
- **A backup taken after the upgrade holds the table.** Restore it together with the rest of the database.

### Rolling back schema 74 (purging a deleted work project, FC-32.1a)

Migration 074 adds `work_project_purges` and recreates the delete refusals of the work-project history tables so that they hold unless a purge of that project is in progress. No existing table is rebuilt and no stored row changes. The upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schema 74. Run the previous release and restore the pre-upgrade backup. Archives, deletions, recoveries and purges made after the upgrade are not in that backup: a project that was
  deleted or archived after it is active again, and **a project purged after the upgrade is back with its thread** (see "Deleted work projects" above).
- **A backup taken after the upgrade holds the ledger.** Restore it together with the rest of the database. The ledger is never edited; a purged project is never restored from it.

### Rolling back schema 75 (what a project was started on, and sidebar folders, FC-32.1b)

Migration 075 adds three empty columns to `work_projects` (`subject_kind`, `subject_ref`, `subject_group_event`: what the project's first request was about) with a trigger that lets them be set once, and rebuilds the small
`ui_layouts` table so that its `page` check also allows `sidebar-folders`. Every saved Agent Map layout is copied unchanged, in the same order, and no work project row changes. The upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schema 75. Run the previous release and restore the pre-upgrade backup. Folders saved and subjects recorded after the upgrade are not in that backup; the folders are
  presentation only, and a project's subject is filled in again from its first request when the upgrade is run again.
- **A backup taken after the upgrade holds the columns and the folders.** Restore it together with the rest of the database.


### Rolling back schema 76 (directory grants, FC-32.2)

Migration 076 adds the empty ledger `project_path_grants` and rebuilds `decisions` so that its `source` check also allows `directory_access`; every decision row and every trigger is kept. The upgrade writes and verifies the
pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schema 76. Run the previous release and restore the pre-upgrade backup. Grants and directory requests made after the upgrade are not in that backup; nothing was
  shared with an agent that the older release can see, because a grant only exists in the new release's sandbox.
- **A backup taken after the upgrade holds the ledger.** Restore it together with the rest of the database and the `controller.json` that lists the roots: a restored grant whose root is not listed blocks the steps that carry it
  (with a message naming the folder) until the root is restored or the grant is revoked.

### Rolling back schemas 68 and 69 (live-agent questions and per-request cloud permission)

Migration 068 adds `runtime_questions`; migration 069 adds `request_cloud_events` and `plan_cloud_origins`. No existing table is touched and no stored row changes. Each upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schemas 68 and 69. Run the previous release and restore the pre-upgrade backup. Questions asked and cloud choices recorded after the upgrade are not in that backup.
- **What a restore means for cloud use.** The older release has no per-request choice, so its repository grants apply again as they did. Check them (`forgecommand repo cloud list`) before the restored controller plans anything.
- **A backup taken after the upgrade holds all three tables**, and a restore brings them back exactly. The two cloud ledgers are never edited; a choice is stopped by adding a `REVOKED` row.
- **A worker's ledger is separate.** A worker moved its own ledger to version 2 for the question table. An older worker release refuses it. Stop the worker with no job running, move its ledger file aside (the working copies and results of finished jobs are not in it) and start the older release.

### Rolling back schema 67 (assessment steps, FC-27.2)

Migration 067 adds two tables: `task_assessment_steps` (the security-assessment steps a task was confirmed with) and `assessment_run_events` (the append-only events of each step's run against an assessment service: the idempotency key, the service's run id, a code, the severity counts and scanner identities, the digest of the report and the name of its evidence file). No existing table is touched and no stored row changes. The upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schema 67. Run the previous release and restore the pre-upgrade backup. Steps and events recorded after the upgrade are not in that backup.
- **A backup taken after the upgrade holds both ledgers**, and a restore brings them back exactly. Neither is ever edited.
- **The report files are separate.** Each completed event names a file in the `assessment-evidence` folder of the runtime directory and keeps its SHA-256. The files are not in the database backup; copy that folder by hand. A restored event whose file is gone, or whose file was changed, no longer verifies and is never trusted.
- **A restore does not resume a scan.** A step that was running when the backup was taken is read again from its recorded run id, or, if only its request was on record, sent again with the same key while the service still keeps it (24 hours by default) and otherwise ended as an error in plain words.

### Rolling back schema 66 (skill fixture runs, FC-23.3)

Migration 066 adds one table, `skill_fixture_runs`: the append-only evidence of the behavioral fixture checks of skills (which skill, which fixture, which kind of agent tool and which build of it, the result and the digest of its normalized outcome, who ran it and when). No existing table is touched and no stored row changes. The upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schema 66. Run the previous release and restore the pre-upgrade backup. Results recorded after the upgrade are not in that backup. Nothing else depends on them: a result changes no skill status, setting, check result or permission.
- **A backup taken after the upgrade holds the ledger.** It is part of the control-plane database backup, and a restore brings it back exactly. The ledger is append-only: nothing edits or deletes a row.
- **The evidence files are separate.** Each row names an `evidence.json` under `<runtime>/skill-fixtures/<run-id>/` and keeps its SHA-256. The files are not in the database backup; copy that folder by hand. A restored row whose file is gone, or whose file was changed, is shown as "does not verify" and is never trusted.
- **Settings export and import do not carry results.** A result belongs to a controller and its agent tool, not to the settings.

### Rolling back schema 65 (task holds, FC-22.3)

Migration 065 adds one table, `task_hold_events`: the append-only ledger of the holds people put on tasks and the releases that end them (who, when, in which mode and why). No existing table is touched and no stored row changes. The upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schema 65. Run the previous release and restore the pre-upgrade backup. Holds placed after the upgrade are not in that backup, and an older release has no hold: a task that was held would be dispatched again. Release the holds you still want to keep as a pause, or pause dispatch, before you roll back.
- **A backup taken after the upgrade holds the ledger.** It is part of the control-plane database backup, a restore brings it back exactly, and it must come back with the task rows it refers to (a hold names a task). The ledger is append-only: nothing edits or deletes a row, so a restored copy is the full history.
- **Settings export and import do not carry holds.** A hold belongs to a task on a controller, not to the settings.
- **A hold is not a pause.** The emergency stop, pause and drain are separate switches with their own recovery; restoring a backup never turns a hold into one of them or the other way around.

### Rolling back schema 64 (saved layouts, FC-22.2)

Migration 064 adds one table, `ui_layouts`: where each person put the nodes of the Agent Map, for each project. No existing table is touched and no stored row changes. The upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schema 64. Run the previous release and restore the pre-upgrade backup. Layouts saved after the upgrade are not in that backup. Losing a layout costs nothing but the time to place the nodes again: it is presentation data that no decision depends on, and the map arranges itself automatically.
- **A backup taken after the upgrade holds the layouts.** They are part of the control-plane database backup and a restore brings them back exactly.
- **Settings export and import do not carry layouts.** A layout belongs to a person on a controller, not to the settings; importing settings never creates, changes or deletes one. To move layouts to another controller, restore a database backup.
- **Resetting is the person's own tool.** "Reset layout" on the Agent Map deletes that person's layout for the project they are looking at; nothing else removes one.

## Kubernetes

Application-level backup remains portable across Kubernetes environments.

VolumeSnapshots may supplement but must not replace the ForgeCommand backup format.

Support restore to a replacement Kubernetes cluster when required external dependencies/secrets are supplied.

### Rolling back schema 78 (task names and thread links, FC-33.2)

Migration 078 adds the nullable `tasks.display_name`, the table `task_name_allocations` (the database's own guarantee that two tasks of one work project never share a name) and an index over the tasks the thread names. It
names every existing task per work project in the order `(created_at, task_id)`. The upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schema 78. Run the previous release and restore the pre-upgrade backup. Names given after the upgrade are not in it.
- **Nothing depends on the names.** The column is nullable and no older statement names it, so a reader of a database that has it would ignore it; a task written without a name is shown by its plan step's title, then its objective's first line.

### Rolling back schema 77 (attachments on messages, FC-32.3)

Migration 077 rebuilds `decisions` (its `source` check also allows `cloud_analysis`) and `request_documents` (its `media_type` check also allows the word-processor type), keeping every row, index and trigger, and adds
the empty `project_instruction_documents`. The upgrade writes and verifies the pre-upgrade backup first.

- **Rollback is a restore.** An older release refuses schema 77. Run the previous release and restore the pre-upgrade backup. Files and decisions made after the upgrade are not in it.
- **The `documents/` folder is part of a backup made by this release.** A backup made by an older release holds the rows (names, types, sizes, digests, scan results) but not the stored files; after a restore from one, a document's file may be missing, and
  the controller then refuses to use it and says so in plain words ("the stored copy ... could not be opened"). Attach the file again. This holds for the files queued instructions hold too.
