# Changelog

All notable changes to ForgeCommand are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the versions follow [Semantic Versioning](https://semver.org/). The product version is not a compatibility check; the database schema number and the contract versions (worker protocol, job contract) are, and they are versioned on their own.

## \[Unreleased]

## \[1.0.0]

### What 1.0.0 is

ForgeCommand 1.0.0 (2026-12-20) is the first public release. It turns a plain-English software request into bounded work for qualified coding agents. It chooses from the models you have set up, keeps the task record in one local database, runs the checks you require, and stops changed work for a person to review before anything is accepted.

It runs in SHADOW mode. It prepares and verifies local commits and never pushes, publishes, merges into a real default branch, deploys or changes credentials.

To install, run `./install.sh` (or, from an offline bundle, `./install.sh --bundle` with `--expected-sha256`), then follow the setup wizard. [The install guide](docs/guides/install.md) has the steps. `forgecommand status` and `forgecommand doctor` show the state of an installation.

### What is in 1.0.0

- Work page: describe the work in plain English, answer the questions it asks, and approve the plan before anything starts. See [Ask for work](docs/guides/ask-for-work.md) and [Answer a decision](docs/guides/answer-a-decision.md).
- Project controls: cancel work with a reason, reject a result with direction, and set what each project may use. See [Project controls](docs/guides/project-controls.md), [Cancel with a reason](docs/guides/cancel-with-a-reason.md) and [Reject with direction](docs/guides/reject-with-direction.md).
- Review page: read the change, the checks and the record of what ran, then accept or send it back. See [Review page](docs/guides/review-page.md).
- Status page: health, capacity, work that needs you, and what each running worker is doing. See [Read status](docs/guides/read-status.md).
- Agent Map: every agent, machine and task as a card with a status line. See [Agent Map](docs/guides/agent-map.md).
- Admin page: models, policies, accounts, certificates and limits, with sensitive changes behind an admin session. See [Admin page](docs/guides/admin-page.md).
- Sign-in: a shared sign-in with a local identity provider, a password or an authenticator code. See [Sign in](docs/guides/sign-in.md), [Password and authenticator](docs/guides/password-authenticator.md) and [Identity provider](docs/guides/identity-provider.md).
- Models and fleets: connect model servers, qualify each model for the jobs you give it, and change a server without retiring the fleet. See [Fleet qualification](docs/guides/fleet-qualification.md) and [Model server changes](docs/guides/model-server-changes.md).
- Worker machines: add machines and clusters, drain and resume them, and share folders with managed machines. See [Machines](docs/guides/machines.md) and [Cloud access](docs/guides/cloud-access.md).
- Skills, tool connections and environments: a registry of skills and connections with an approval step for each, and environments built from queued parts. See [Skills](docs/guides/skills.md), [Approve a script](docs/guides/approve-a-script.md) and [Environments](docs/guides/environments.md).
- Plan templates and adapters: repeatable plans with a hold for high-risk work, and adapters that connect an agent program. See [Plan templates](docs/guides/plan-templates.md) and [Adapters](docs/guides/adapters.md).
- Security assessments: assessment steps with their own approval path. See [Security assessments](docs/guides/security-assessments.md).
- Install and operate: a setup wizard, a container install, a Kubernetes install, an offline bundle, backup and restore, and an upgrade plan. See [Setup wizard](docs/guides/setup-wizard.md), [Install with containers](docs/guides/install-container.md), [Install on Kubernetes](docs/guides/install-kubernetes.md), [Offline bundle](docs/guides/offline-bundle.md) and [Update dependencies offline](docs/guides/update-dependencies-offline.md).
- Verified TLS to model servers: pinned certificates, a certificate list and renewal from the command line or the Admin page. See [Certificates](docs/operations/certificates.md).
- Command line: administration commands with plain refusals and `--json` output for scripts. See [Administer from the command line](docs/guides/administer-from-the-cli.md). The guides are also readable on the Docs page ([Docs page](docs/guides/docs-page.md)).
- Delete, Reset and Start over handle read-only files and offer to remove everything else they made.
- The setup wizard speaks plainly, marks skipped steps and re-asks after a refused answer.
- Status groups running tasks by request, and six more guides end with an "If something goes wrong" section.
- Model servers have a max risk and slots, set in Admin, and the Active Fleet card says what is first on each job list.
- Answers and plans show in the Work thread, which opens at the newest message; a stopped step says what happened, offers Retry and Cancel on its line, and at the attempt limit can retry one more round with your directions.
- The Status page says why model servers are blocked, and a planner failure says what each planner did.
- An agent refused one operation keeps working, and one that ends without a result is tried again.
- A stopped or canceled step says which branch in the project folder holds its newest work.
- Add a project turns a new folder, or one with no commit, into a project.
- An upgrade requalifies the Fleet, then asks to activate it.
- The Review page shows the raised risk and why, reads Markdown, and says where the files are.

### Known limits

What ForgeCommand does not do today, who would notice, and what to do instead is on one page: [Known limitations](docs/LIMITATIONS.md).

### Upgrading from a development build

The installer makes a new private environment for the release, and the controller migrates its database after taking a backup. Run `forgecommand backup create --include-config` first if you want a copy of your own, and run `forgecommand upgrade plan` to see what an upgrade would do. Do not move a database back to an older release.

Changes a script or a person may notice:

- `error.code` in `--json` output is now `REFUSED` where it was `CONDUCTOR_ERROR`, for a refusal with no more specific code.
- A command that fails in a way nobody planned for prints one plain error line and exits 3. With `--json` it is the `INTERNAL_ERROR` envelope, or `DATABASE_ERROR` for an unreadable database. Set `FORGECOMMAND_DEBUG=1` for detail.
- `forgecommand status --json` no longer carries the two health keys named after a model family. Read `inference_primary_healthy` and `inference_utility_healthy`.
- A confirmed HIGH or CRITICAL plan returns `PLAN_CONFIRMED_NOT_DISPATCHED` where it returned `HUMAN_PLAN_APPROVAL_REQUIRED`. The old name is deprecated and still accepted, so match the new one in scripts.
- `forgecommand task show --json` and `forgecommand adapter status --json` gain new fields (`detail`, `benchmark_run_id`). Nothing was removed.
- `backup create`, `gc apply`, `upgrade apply` and `restore apply` record the operating-system account as `local-uid-<uid>` where they recorded `operator`.
- The `model_review_high` profile flag is retired. Profiles that set it still load, and `forgecommand doctor` names each one.
- A listener that takes plain HTTP behind an Ingress or a reverse proxy needs the public host name. On Kubernetes run `forgecommand setup kubernetes --resume` once; on Docker Compose run `sh deploy/compose/settings.sh plan --allow-host NAME`.
- An off-host model endpoint that has only the plain-HTTP acknowledgment is disabled, not refused at load. Use verified HTTPS, or set `insecure_network: true` as well.
- Times on pages and in command output use a 12-hour clock with the zone abbreviation; `--json` and stored values are unchanged.
- `forgecommand workers list` (and its `--json`) shows only the workers running now. Add `--all` to list finished ones too.
- A script that runs `./install.sh --bundle` without a digest now stops and prints the two choices. Pass `--expected-sha256 "<digest>"` with the digest from the `SHA256SUMS SHA-256:` line the build printed, or `--no-expected-sha256` for a bundle you built yourself.
- Plain command output is shorter. The intent line appears only with `--json`, a one-line result has no "Result of" heading, the note about the full result appears only after a failure or a shortened answer, and the error line no longer ends in `(REFUSED)`. `forgecommand doctor` prints its lines in a new form, and a refusal for an unknown task names `forgecommand task list`. `--json` fields and doctor check ids are unchanged.
- `forgecommand --help` lists `benchmark` and `health` on a "More commands" line. `forgecommand completion` is new, for bash, zsh and fish. The install script's usage and bundle messages show the bundle command with its digest.

## \[0.4.0] - 2026-11-27

A development release. It added the setup wizard's optional step for more model servers, a worker-only install (`./install.sh --worker`), the offline install bundle, the Docs page reading its documents from the controller, tool probes in the sandbox, safer shared-folder copies, and more exact remote-worker checks. It also tightened shutdown so nothing writes to the state folder after the controller stops.

## \[0.3.0] - 2026-11-02

The first deployed batch of the approved page design, with no database migration. The Work start view became the New project chat screen. The Agent Map draws every node as a card with a status line, hides agents and machines that are not answering until you ask to see them, and shows a fixed Controller card.

## \[0.2.0] - 2026-11-02

The first version after the 0.1.0 baseline. It added work projects and the conversational Work page, the skills and tool-connection registry, the Agent Map, the external job contract, security-assessment steps, worker machines and clusters, and a shared sign-in with a local identity provider.

## \[0.1.0] - 2026-10-18

The baseline: the controller, worker, durable SQLite database, verification, review, recovery and publication ledger as first assembled in this repository. It added repository groups with policies and capacity limits, hosted model services called with a stored key, and jobs with ordered fallback lists and per-job qualification.
