# Benchmarks

Benchmarks record how an adapter performs on a fixed set of tasks so that
components can be compared fairly. A benchmark never enables, promotes, or
routes work to anything; enabling an adapter is always a separate,
confirmed step (see [adapters](adapters.md)).

## What is recorded

- **Subject**: what is being measured, namely one registered adapter profile,
  its version, and optionally the machine and an existing endpoint benchmark
  target.
- **Task set**: the exact tasks (by digest) and the scorer used to judge
  them.
- **Trial**: one run of one task by one subject, with its outcome, whether the
  result was accepted, wall-clock time, retries, failure class, review
  decision and finding count, and tokens, cost, and memory where they were
  actually measured.
- **Annotation**: human rework added afterward.

One attempt is counted as one trial: a second trial for the same attempt is
refused (a database index enforces it from schema 41). Trials entered by hand
without an attempt are recorded as fixture trials and are not affected.

Values that were not measured stay empty. They are never recorded as zero.
Nothing recorded is ever changed or deleted, so historical comparisons
remain available.

## Commands

```bash
forgecommand benchmark subject --subject-id ID --adapter-id ADAPTER --version V --actor NAME --reason TEXT
forgecommand benchmark task-set --task-set-id ID --task-digest DIGEST --scorer-id ID --scorer-version V --actor NAME --reason TEXT
forgecommand benchmark trial --trial-id ID --subject-id ID --task-set-id ID --task-digest DIGEST --run-id ID --attempt-id ATTEMPT --actor NAME --reason TEXT
forgecommand benchmark annotate --annotation-id ID --trial-id ID --rework yes --minutes 15 --actor NAME --reason TEXT
forgecommand benchmark compare --subject-id A --subject-id B
```

See [What only the command line does](guides/administer-from-the-cli.md#what-only-the-command-line-does).

A trial can be derived from a finished attempt (`--attempt-id`), or entered
explicitly with `--outcome` and whatever measurements exist; explicit
measurements need `--usage-source-note`, and cost needs `--currency`.

A trial derived from an attempt is held to controller evidence:

- **It must belong to the subject.** The attempt's recorded capability claim
  must be the subject's qualified capability on the subject's machine. An
  attempt with no recorded claim, or one produced by a different capability or
  machine, is refused with a message naming both, because crediting one subject
  with another's attempt would corrupt every comparison.
- **The outcome comes from the controller, never from the worker.** It is
  derived from the task's state and the controller's own verification record.
  The worker's result packet, including its reported status, is untrusted
  evidence and does not decide it. Retries count earlier attempts that the
  failure policy retried, not human rework attempts.

`compare` is read-only. It summarizes acceptance rate, wall-clock time,
retries, failures, review findings, rework, and usage. It refuses to compare
subjects measured on different task sets or scorers, and also subjects that
were not measured on the same tasks of that set (it names how many tasks each
is missing), because those numbers would not be comparable. The result reports
`tasks_measured`.

The older endpoint protocol smoke benchmark (`forgecommand benchmark packs`)
is unchanged.
