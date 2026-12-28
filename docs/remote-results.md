# Remote results

When work runs on another machine, its result comes back to the controller as
an inert Git artifact, not as a push. The controller checks the artifact and
then runs the same verification, review, and integration steps as for local
work. The built-in pull adapter (machines that connect out to the controller; see
the operations guide) uses this path: when a machine reports that a step finished,
the controller fetches, quarantines, re-creates and verifies the result by itself
and then continues exactly as for local work. A result the controller rejects is
treated like any rejected worker result; a transfer that fails for a reason that is
not the worker's (the controller's disk, a timeout) is tried again after a short
pause. Work handed over by a machine after the controller had moved on is imported
the same way but kept as evidence only and never applied.

## How a result comes back

1. The remote worker finishes and its machine reports an exit with a result
   manifest: the digests and sizes of the result packet and Git bundle, the
   base commit, and the remote candidate commit.
2. The controller authorizes one transfer for that attempt and records it
   before any bytes move.
3. The artifact is streamed into the controller's runtime directory with a
   size limit (128 MiB for the bundle, 1 MiB for the packet), then checked
   against the declared digests.
4. The bundle must contain exactly one commit on top of the recorded base,
   with no merges, no submodule links, no symbolic links outside the task
   scope, and exactly the files the result packet declares. Renames count as
   a deletion plus an addition.
5. The commit is imported into a quarantine reference,
   `refs/forgecommand/quarantine/<attempt_id>`. Your branches, `HEAD`, and
   index are never changed.
6. The controller writes the same tree into a fresh local worktree and makes
   its own candidate commit. The remote commit identifier is kept only as
   provenance.
7. From here the result follows the normal path: deterministic verification,
   review, and integration, stopping for human approval. Nothing is pushed or
   published.

Results with no code change (for example "no change" or "blocked") return
only the result packet.

## Commands

```bash
forgecommand result transfer --attempt-id ATTEMPT_ID --actor NAME --reason TEXT
forgecommand result show --attempt-id ATTEMPT_ID
```

`show` is read-only. Without an installed remote runtime adapter, `transfer`
reports that no adapter is installed and changes nothing.

## Failures

- **Corrupt, truncated, or oversized artifact**: the transfer is rejected
  with evidence, the task keeps waiting for its result, and the transfer can
  be retried.
- **Interrupted transfer**: partial files are discarded and the transfer
  resumes safely, including after a controller restart.
- **Same artifact sent twice**: the second transfer changes nothing.
- **A different result for the same attempt**: this is treated as a
  conflict, so the result is rejected through the normal rejection path, its
  capacity is released, and the retry policy decides what happens next.

The remote copy of a result is never deleted by this release, and quarantine
references are never removed automatically.

## Git safety

Controller Git commands run with system and global Git configuration
disabled, without repository hooks, and without attribute-selected filter or
diff drivers. A repository whose local configuration defines a filter or
external diff driver is refused rather than silently changed.
