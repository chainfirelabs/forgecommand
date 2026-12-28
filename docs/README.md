# Documentation map

Start with [Install ForgeCommand](guides/install.md). Each guide in the first four lists below is also on the Docs page of a running ForgeCommand. The lists after them hold longer guides, contracts and reference documents for integrators and for people who work on ForgeCommand. The Docs page does not show those.

## What ForgeCommand is

A ForgeCommand installation runs in SHADOW mode by default: local work can be prepared and
verified, but the controller cannot publish, push, merge, deploy, or change credentials.
A new controller is not paused. After the setup wizard finishes, `forgecommand status` shows
`Paused: no` and `Workers draining: no`, and the controller takes work because a Fleet is active.
The read-only dashboard is on the controller's loopback address (`http://127.0.0.1:8765` by default).
The Work, Review, Admin and Docs pages are on the sign-in page, which the setup wizard offers
to turn on, at `http://127.0.0.1:8766` by default, and at an HTTPS name such as
`https://controller.example.test` if you configure one.

Qualification is bound to the exact source, executable, configuration, hardware, role, and
capacity, so any material change requires fresh qualification. The wizard qualifies and activates
the first Fleet; to qualify again later, see [Fleet qualification](guides/fleet-qualification.md).
Publication stays manual and separately approved.

## Install and set up

- [Install ForgeCommand](guides/install.md): run one command on the host, then the wizard, then
  [open the dashboard and sign in for the first time](guides/install.md#open-the-dashboard-and-sign-in-for-the-first-time).
- [Set up with the wizard](guides/setup-wizard.md): follow each step, and see what to do when one fails.
- [Install in a container](guides/install-container.md) or [install on Kubernetes](guides/install-kubernetes.md) to run it off the host.
- [Build an offline bundle](guides/offline-bundle.md) for a host with no network. Then [update dependencies on an air-gapped install](guides/update-dependencies-offline.md).

## Use it

- [Sign in](guides/sign-in.md) with a password, a setup code, an access token or an identity provider.
- [Ask for work](guides/ask-for-work.md), then [answer a decision](guides/answer-a-decision.md),
  [control a project](guides/project-controls.md), [cancel with a reason](guides/cancel-with-a-reason.md)
  or [reject with direction](guides/reject-with-direction.md).
- [Use the Review page](guides/review-page.md) to check results, and [approve a script](guides/approve-a-script.md) before it runs.
- [Read the Status page](guides/read-status.md), [use the Agent Map](guides/agent-map.md) and [use the Docs page](guides/docs-page.md).
- [Add a password authenticator](guides/password-authenticator.md) to an account.
- [Look up a term in the Glossary](guides/glossary.md): what the controller, a worker, an agent and the other words on the pages mean.

## Administer

- [Use the Admin page](guides/admin-page.md) or [administer ForgeCommand from the command line](guides/administer-from-the-cli.md).
  The command-line guide also covers [upgrade, backup and restore](guides/install.md#upgrade-later) and [removal](guides/install.md#remove-forgecommand).
- [Add machines and look after certificates](guides/machines.md). The [certificates reference](operations/certificates.md) has the detail.
- [Qualify a Fleet](guides/fleet-qualification.md), [add a role, add a server or change a model](guides/model-server-changes.md),
  and learn [the agent tool](guides/agent-tool.md).
- [Turn cloud access on and off](guides/cloud-access.md) and [sign in through an identity provider](guides/identity-provider.md).
- Set up [environments](guides/environments.md), [plan templates](guides/plan-templates.md), [adapters](guides/adapters.md),
  [skills](guides/skills.md) and [security assessments](guides/security-assessments.md).

## Limits and the capability registry

- [Known limitations](LIMITATIONS.md): what ForgeCommand does not do today, and what to do instead.
- [Capability registry](capabilities-deployment.md): read `GET /api/v1/capabilities/deployment` to see what this deployment can do with attachments, images and skills. It explains every field and how the Work page's + menu uses them.

## Longer guides and reference documents (not on the Docs page)

These documents are packaged but not shown on the Docs page, and some of them overlap the guides above.

- [Install ForgeCommand](guides/install.md) and [set up with the wizard](guides/setup-wizard.md): install on the host, then
  [upgrade](guides/install.md#upgrade-later), [back up and restore](guides/administer-from-the-cli.md#make-and-check-a-backup) or [remove](guides/install.md#remove-forgecommand) it.
  [Add machines](guides/machines.md) and [build an offline bundle](guides/offline-bundle.md) go with them.
  With no network, [update dependencies on an air-gapped install](guides/update-dependencies-offline.md).
- [Ask for work](guides/ask-for-work.md), [read the status](guides/read-status.md) and
  [administer from the command line](guides/administer-from-the-cli.md#check-the-machine): submit
  a request, watch the work, and return to safe standby.
- [Turn the starter skills on and off](guides/skills.md): register skills and
  tool-server connections, give them to tasks, and check what an agent gets.
- [Agent configurations](agent-configurations.md): limit what the planner, a
  reviewer or a worker is given, such as instructions, skills, lower limits or one model.
  They are versioned and off by default, and never allow more than the existing rules.
- [Connect a security-assessment service](guides/security-assessments.md): register
  the connection, store its key, probe it, name assessments in plans, read the
  evidence, and optionally require a passing result before integration.
- [Workstation setup reference](workstation-setup.md): how inspect, plan, apply,
  import and rollback behave.
- [Operations runbook](operations/README.md) and
  [recovery runbook](recovery/README.md): run ForgeCommand day to day and handle incidents.
- [Machine registry](machine-registry.md): how a machine is identified, when it is ready,
  and how it is reconciled after lost contact.
- [Remote results](remote-results.md) and [capacity policy](capacity.md):
  how quarantined results come back, and how to set capacity pools.
- [Adapters](adapters.md), [review policy](review-policy.md) and
  [benchmarks](benchmarks.md): replace a component and measure it.
- [Operating profiles](operating-profiles.md) and
  [observability](observability.md): set policy overlays, and read operator state,
  traces and metrics.
- [Jobs API](jobs-api.md): build an automation client that submits bounded work through a plan template and follows it to a result.
  [Job contract v1](contracts/job-contract-v1.md) is the contract for that API.
- [Work projects v1](contracts/work-projects-v1.md): the back-end contract for conversation workspaces, with examples checked against the code.
- [Capability registry](capabilities-deployment.md): read what this deployment can do with attachments, images and skills.
- [The Agent Map](guides/agent-map.md): read the page that shows who is doing what.
- [Agent Map API](agent-map-api.md): read the graph of agents, machines, attempts and work (`GET /api/v1/agent-map`).
- [Signing in through a shared local identity provider](guides/identity-provider.md): set up an OpenID Connect provider that several local products share, and fix problems with it.
- [Activity API](activity-api.md): poll the counts-only `GET /api/v1/activity` from a hub with a narrow `hub:read` token.
- [Administer from the command line](guides/administer-from-the-cli.md) covers tokens and who the history names. [Ask for work](guides/ask-for-work.md) covers cloud permission for one request and answering a running agent.
  See [deployment options](deployment-options.md) for where to run it, and
  [upgrades, backups, diagnostics, and cleanup](guides/administer-from-the-cli.md) for care of a running install.
- [Environment preview guide](environment-preview-guide.md): preview and confirm a change
  across several repositories, read-only.

## Deployment

Deploy ForgeCommand on a single host, in a container, in Kubernetes, or fully offline.

- [Deployment options](deployment-options.md): compare host, container, Kubernetes, and offline paths.
- [Install in a container](guides/install-container.md) and [install on Kubernetes](guides/install-kubernetes.md): the task guides for each.
- [Helm chart README](../deploy/helm/forgecommand/README.md): chart values, prerequisites, and quick start.

The workstation guides describe one kind of installation (a single host with a user service).
The platform documents are portable contracts and make no assumption about any particular
host, model, port, or private network.

## Contracts for integrators

- [Jobs API](jobs-api.md): build an automation client that submits bounded work through a plan template and follows it to a result.
  [Job contract v1](contracts/job-contract-v1.md) is the contract for that API. It covers version negotiation, the state machine, errors, retries, the fixture server and the contract suite.
- [Work projects v1](contracts/work-projects-v1.md): the back-end contract for conversation workspaces. It covers projects, members and roles, the thread, queued instructions, decisions and personal preferences.
- [Agent Map API](agent-map-api.md): read the "who is doing what" graph of agents, machines, attempts and work (`GET /api/v1/agent-map`). It has the redaction rules and a full example.
- [Activity API](activity-api.md): poll the counts-only, read-only `GET /api/v1/activity` from a hub with a narrow `hub:read` token. Every field is defined, and the page says what it never shows.
- Portable Platform contracts: [endpoint import and probing](platform-endpoints.md) and
  [benchmark and qualification](platform-benchmark-qualification.md).

## Product and architecture

- [Product requirements](product-requirements-v1.0.md) and
  [UX contract](ux-contract-v1.0.md)
- [Changelog](../CHANGELOG.md)
- [Architecture](architecture/README.md) and
  [architecture decisions](architecture/decisions.md)
- [Security model](security-model/README.md), [policy profiles](policies/README.md),
  [repository registry](repository-registry/README.md), and
  [provider adapters](provider-adapters/README.md)
- [Testing](testing/README.md)

## Development records (not user guidance)

Everything below is the project's own working record: current state, validation evidence,
and the development workflow. Current code, contracts, migrations, tests, and the documents
above define what exists; these explain how it was built. The stage specifications,
decision log, review findings and prompts moved out of the repository to the project's
internal records.

- [State](state/CURRENT.md): current state and active gate.
- [Validation record](validation.md): dated release and source evidence.
- [Product target documents](product/usability-principles.md) (usability, security,
  deployment, backup and recovery, interfaces, Kubernetes).
- [Architecture invariants](architecture/invariants.md),
  [runtime neutrality](architecture/runtime-neutrality.md),
  [Herdr boundaries](architecture/herdr-boundaries.md), and
  [context protocol](architecture/context-protocol.md).
- [Development](development/README.md): the development workflow and policy. [Releases and versions](development/releases.md) covers numbering, tagging, what controller and worker check, and the installed commands. [Questions from a running agent](development/live-agent-questions.md) covers how an agent asks a person and continues the same session.

## Historical records

The records of earlier development stages, implementation slices and Platform 10.3 slices were removed from the
tree. They are in git history at commit c9cb0eeb, under `docs/archive/`. They are not current operator guidance. Do not
follow commands in them unless a current document explicitly directs you to a specific record.
