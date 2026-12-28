# Recovery runbook

Use this runbook after a crash, forced restart, missing worker, uncertain process state, or suspected database problem. The priority is to stop new work and preserve evidence.

## 1. Stop new work

```bash
forgecommand emergency-stop
forgecommand workers drain
forgecommand pause
forgecommand status
```

The installed `forgecommand` command finds its controller (`~/.local/state/forgecommand`) on its own; to use another, pass `--root PATH` or set `FORGECOMMAND_ROOT`. See [where the files live](../guides/install.md#where-the-files-live).

## 2. Reconcile saved state

```bash
forgecommand recover
forgecommand blockers
forgecommand workers list
forgecommand task list
```

Recovery is result-first: it checks for a durable `ResultPacket` before expiring a lease or declaring a worker missing. A valid packet is verified. A malformed packet is preserved and rejected. A worker that ended without a packet is not treated as successful.

If process identity is ambiguous, the controller keeps the lease and capacity protected. Do not manually start a duplicate worker.

After reconciliation, see what now needs your attention:

```bash
forgecommand attention
```

This shows any failed runtimes whose evidence was preserved, stale decisions that changed while you were not looking, or any other blocker now needing action. Press `k` to acknowledge a failed runtime (marking it as seen without deleting its preserved result). Press `x` to clear an emergency stop after the discrepancy is understood and verified.

## 3. Create and verify a backup

```bash
BACKUP_PATH='/absolute/path/CHANGE_ME/controller-backup.sqlite3'
forgecommand backup "$BACKUP_PATH"
python3 -m sqlite3 "$BACKUP_PATH" "PRAGMA integrity_check;"
```

If the Python SQLite command-line entry point is unavailable, open the backup with a separate trusted SQLite tool and run `PRAGMA integrity_check;`. The expected result is `ok`.

## 4. Inspect preserved Git work

Inspect the task, worktree, branch, base commit, candidate commit, and integration commit recorded by the controller. Never delete a worktree or branch while its ownership is uncertain. A missing worktree paired with an existing controller branch stops for manual review rather than guessing.

For an interrupted remote operation, compare the observed remote commit with both the recorded old commit and intended new commit. A third value is remote divergence and must block automation.

## 5. Restore only while stopped

Stop the user service before replacing a damaged database:

```bash
systemctl --user stop forgecommand-workstation.service
```

Preserve the damaged database plus its write-ahead log (`-wal`) and shared-memory (`-shm`) files. Restore only a verified backup. Start the service, run `recover`, and inspect all blockers before clearing the emergency stop.

```bash
systemctl --user start forgecommand-workstation.service
forgecommand recover
forgecommand doctor
forgecommand clear-emergency-stop --reason "backup restored and controller state reconciled"
```

Do not downgrade the database in place, edit rows manually, discard partial work, or retry an uncertain remote mutation.

## 6. Model change interruption and rollback

When a model change is interrupted (process stop, network failure, or declined confirmation), resume it with the plan ID printed when it was interrupted:

```bash
PLAN_ID='CHANGE_ME'  # from the interrupted output
forgecommand model change --resume "$PLAN_ID" \
  --actor CHANGE_ME --reason "Resumed the model change"
```

A resumed change continues from the last completed step; no step is repeated.

When you have reverted a model server to its previous state (downgraded the container, file, or configuration), roll back ForgeCommand to match:

```bash
forgecommand model rollback --endpoint local-primary \
  --actor CHANGE_ME --reason "Reverted the model server"
```

The rollback verifies that the running server shows the previous identity before restoring the previous endpoint configuration and Fleet version. It refuses plainly with the actual difference if the server does not match. When the previous qualification has expired, it prints the command to requalify before activation.

### Config file must be a regular file

Do not use a symbolic link for `config/controller.json`. Both `model apply` and `model rollback` refuse with `CONFIG_NOT_REGULAR` if the configuration file is a symbolic link. Use a regular file.

For full details, see [Change a model](../guides/model-server-changes.md#change-a-model).

## Leftover worker runner directories

Each worker runs from a private runner directory under `$XDG_RUNTIME_DIR/forgecommand/`, which is held in memory.
ForgeCommand removes a runner directory once its worker has provably ended: at controller start (`recover`), before
each dispatch, every minute in the background, after a confirmed cancel, and around every `qualification run`. Before
removal it keeps a bounded, redacted copy of the supervisor and terminal logs under `.runtime/runner-evidence/`.
A directory whose worker might still be running, or whose state cannot be read, is kept and reported, never guessed.

`forgecommand doctor` shows the footprint as `runtime.runner_directories` (DEGRADED above 1 GiB or more than 20
directories with no live worker). The runtime directory is shared by every ForgeCommand controller of the same user,
so only this controller's own directories count (a directory belongs to this controller when the database named in its
`supervisor.json` is this controller's database). Directories of another controller, for example ones left by a test
or qualification run whose database is gone, are shown on one informational line, never change health, and are never
removed by this controller; delete them yourself when no ForgeCommand test or qualification run is using them. To clean
by hand:

```bash
forgecommand runners clean --dry-run
forgecommand runners clean
```

The first shows what would be removed and what would be kept, with the reason for each; the second removes only
directories whose process, lock and recorded identity prove the worker gone. It is safe while the controller is
running. Directories of another controller are listed apart ("not ours") and the JSON gains `other_controllers`
(path, runner id, the database it names, whether that database exists, bytes). When this controller has nothing of its
own left, the command says so. An administrator can do the same from the Admin page (Maintenance tab, **Finished worker folders**: preview, then confirm). OMP's native modules are shared read-only from `.runtime/omp-cache/` on disk instead of being copied into
each runner directory.

## Group projects from before schema 75

Work projects started on a repository group before schema 75 do not follow the group: their links were recorded as the
controller's own, so a repository that joins the group later is not linked to them and one that leaves it is not
unlinked. The follow step leaves such a project alone on purpose, because it cannot tell the links that came from the
group from any other. An operator can mark the right links as the group's own once; from then on those projects follow
their group like newer ones. Run it by hand, first as a dry run:

```bash
forgecommand work-projects backfill-group-links
forgecommand work-projects backfill-group-links --apply
```

An administrator can do the same from the Admin page (Maintenance tab, **Group links of older projects**: preview, then confirm).

To choose another controller, put `--root` before the command name (`forgecommand --root PATH work-projects ...`).

The first changes nothing: it opens the database read-only and lists, for each project, the repositories it would mark,
what the next follow pass would then link, and the projects it would skip with the reason. The second makes the change,
one project at a time. It marks only a repository that is linked now, was linked by the controller for a request, is in
the group snapshot of that project's own group request, is still in the group, and is not the repository of any other
request of the project (a link made for such a request looks the same, so it is left alone). If one of those other
request files cannot be read, nothing is marked for that project and it is reported as skipped. It never unlinks anything,
never changes what a project was started on, and never marks a link a person made, a repository that left the group, a
project whose group was deleted or made again, or a project that already follows its group. Each marked project gets one
short message in its thread and one audit row (`WORK_PROJECT_GROUP_LINKS_BACKFILLED`) naming the operator. It is safe
beside a running controller (it takes no controller lock) and safe to run again: a second `--apply` writes nothing. A
project whose subject is not recorded yet is skipped; the controller records it on its next pass, and the command can be
run again. "Looked at" counts every group project examined, including those that already follow their group.

A dry run looks like this (plain output; `--json` prints the same facts as JSON, up to 500 projects):

```text
Dry run, nothing was changed. Group projects from before schema 75: 17 looked at, 2 would be marked, 1 skipped, 14 already follow their group.
  would mark pj-0123456789abcdef (group example-group): example/api, example/web
    the next pass would also link: example/docs
  would mark pj-fedcba9876543210 (group example-group): example/api
  skipped pj-00112233445566aa (group example-group): A request of this project could not be read, so it is not known which links came from the group; link or unlink its repositories by hand. Nothing was changed.

What to do next:
  1. Nothing was changed. To make this change, run `forgecommand --root /home/example/.local/state/forgecommand work-projects backfill-group-links --apply`. It is safe beside a running controller and safe to run again.
```

`--apply` prints the same list with "marked" in place of "would mark", then "Nothing needs your attention."; a second `--apply` reports `0 marked` and writes nothing:

```text
Group projects from before schema 75: 17 looked at, 2 marked, 1 skipped, 14 already follow their group.
  marked pj-0123456789abcdef (group example-group): example/api, example/web
    the controller will also link, on its next pass: example/docs
  marked pj-fedcba9876543210 (group example-group): example/api
  skipped pj-00112233445566aa (group example-group): A request of this project could not be read, so it is not known which links came from the group; link or unlink its repositories by hand. Nothing was changed.

Nothing needs your attention.
```
