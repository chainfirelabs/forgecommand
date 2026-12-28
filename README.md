<div align="center">

<h1><picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/wordmark-dark.svg"><img alt="ForgeCommand by ChainFire Labs" src="docs/readme/wordmark-light.svg" width="448"></picture></h1>

<b>Plain-English requests, carried out by qualified local models.</b><br>
<b>Checked by the controller. Reviewed by you.</b><br><br>

<a href="LICENSE"><img alt="License: Apache-2.0" src="docs/readme/badge-license.svg"></a>
<img alt="Python 3.12 or newer" src="docs/readme/badge-python.svg">
<a href="#get-started"><img alt="Runs self-hosted" src="docs/readme/badge-self-hosted.svg"></a>
<a href="#your-code-stays-yours"><img alt="Release mode: SHADOW" src="docs/readme/badge-shadow.svg"></a>
<img alt="Models: local LLMs" src="docs/readme/badge-local-llms.svg"><br><br>

<i>Command the Agents · Forge the Product</i><br><br>

<a href="#what-it-does">What it does</a> · <a href="#what-it-looks-like">What it looks like</a> · <a href="#get-started">Get started</a> · <a href="#your-code-stays-yours">Your code stays yours</a> · <a href="#learn-more">Learn more</a> · <a href="#about">About</a><br><br>

<code>./install.sh</code><br>

</div>
<br>

ForgeCommand turns a plain-English software request into bounded work for qualified coding agents. It chooses from the available local Large Language Models (LLMs), keeps the authoritative task record in SQLite, runs required checks, and stops changed work for human review.

Ask ForgeCommand the questions you would ask a trusted colleague:

- *"Can you add input checks to the sign-up form and cover them with tests?"*
- *"Why does this test fail, and can you fix it?"*
- *"Can you bring the docs in line with the new command-line options?"*
- *"Can you rename this setting everywhere and keep the old name working?"*
- *"Can you add tests for the date parsing, including the odd cases?"*

ForgeCommand plans the work, runs it on qualified local models, checks it, and stops it for your review.

---

## What it does

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/flow-dark.svg"><img alt="A request becomes a plan, runs on qualified local agents, passes required checks, and stops for human review" src="docs/readme/flow-light.svg" width="880"></picture>
</div>

A request becomes steps with a stated file scope, required checks, and a risk level. The controller dispatches only through an Active Fleet capability with fresh qualification evidence, available capacity, and policy approval, and a healthy model-server response is not enough. SQLite is the authoritative control-plane record, and the controller alone changes task and orchestration state.

The controller runs the checks itself, and a worker saying "done" never means the controller accepted the work. Changed work waits for human review, and workers cannot approve their own work or expand their scope. Work stops when the model, runtime, policy, remote, or verification state is unknown.

The dashboard on loopback at `http://127.0.0.1:8765/` is read-only and opens the Status page. The Work page and its projects need the sign-in page ([how to turn it on and sign in](docs/guides/install.md#open-the-dashboard-and-sign-in-for-the-first-time)). Remote devices can act from the dashboard only with an action token over the authenticated listener, and no action can publish.

You can install on one host, in a container, in Kubernetes, or fully offline: see [Install ForgeCommand](docs/guides/install.md), [in a container](docs/guides/install-container.md), [in Kubernetes](docs/guides/install-kubernetes.md) and [offline](docs/guides/offline-bundle.md).

---

## What it looks like

<table>
<tr>
<td align="center" width="50%"><a href="docs/readme/screens/sign-in.png"><img alt="The ForgeCommand sign-in page with name and password fields" src="docs/readme/screens/thumbs/sign-in.png" width="440"></a><br><b>Sign in</b><br><sub>Sign in with a name and password, a setup code or an access token.</sub></td>
<td align="center" width="50%"><a href="docs/readme/screens/status.png"><img alt="The Status page with counts of waiting work and a health summary of the controller, workers and models" src="docs/readme/screens/thumbs/status.png" width="440"></a><br><b>Status</b><br><sub>Counts of waiting and blocked work, and the health of the controller, workers and models.</sub></td>
</tr>
<tr>
<td align="center" width="50%"><a href="docs/readme/screens/work.png"><img alt="The Work page showing one project with its conversation, queued messages and a box for the next message" src="docs/readme/screens/thumbs/work.png" width="440"></a><br><b>Work</b><br><sub>Each request is a project: describe the work in plain words, then follow and steer it.</sub></td>
<td align="center" width="50%"><a href="docs/readme/screens/agent-map.png"><img alt="The Agent Map page showing the controller, two requests, their plans and tasks in different states" src="docs/readme/screens/thumbs/agent-map.png" width="440"></a><br><b>Agent Map</b><br><sub>See which agents are online, busy or blocked, and how a request, its plan and its tasks connect.</sub></td>
</tr>
</table>

---

## Get started

You need Python 3.12 or newer with its venv module, and a copy of this source. The installer checks Python first and prints the command that installs it if it is missing; it writes nothing until that is fixed.

1. From the source folder, run one command. It installs ForgeCommand for your user and starts the setup wizard, which configures it step by step and asks before it writes anything:

   ```bash
   ./install.sh
   ```

2. The [setup wizard guide](docs/guides/setup-wizard.md) covers each step it takes. It connects your model server, qualifies a Fleet and, after you type yes, activates it. Afterward the `forgecommand` command is in `~/.local/bin`, `forgecommand-workstation.service` is running, your repository is registered and the Fleet is active; no shell function or `--root` is needed.
3. Run `forgecommand status` to see what state your installation is in, and `forgecommand doctor` to check it. After the wizard, `forgecommand status` shows `Paused: no`. [Read status](docs/guides/read-status.md) says what each answer means.
4. Open the sign-in page at `http://127.0.0.1:8766` and sign in as the first administrator, then open Work. [Open the dashboard and sign in for the first time](docs/guides/install.md#open-the-dashboard-and-sign-in-for-the-first-time) has the steps.
5. Send one request from the Work page, as [Ask for work](docs/guides/ask-for-work.md) describes, or from the command line: see *A first request* below.

A new controller is not paused, and the wizard leaves a Fleet with fresh qualification active, so it takes work as soon as you send a request. To qualify again later, see [Fleet qualification](docs/guides/fleet-qualification.md).

<details>
<summary><b>A typical installation</b></summary>

<br>

A typical installation uses:

- an agent command-line tool with a cloud model for planning and independent review, only when you have granted it;
- a primary local model for complex implementation;
- a smaller local model for lighter tasks when it is qualified and healthy;
- an optional larger advisor endpoint, normally kept offline to save resources;
- Open Multi-Agent Platform (OMP) as the local worker runtime; and
- ForgeCommand as the source of truth for plans, permissions, verification, recovery, and approval state.

The endpoint pool is optional: any server may be offline. A **Fleet** is a named list of model endpoints and roles; for example `example-fleet`. The **Active Fleet** is the one you have explicitly activated. A **fresh qualification** is recent, exact evidence that a specific model, harness, configuration, hardware profile, role, and capacity are safe to use. The controller dispatches only through an Active Fleet capability with that fresh evidence, available capacity, and policy approval.

Inspect the current state (a new controller is not paused: it takes no work until a Fleet with fresh qualification is active):

```bash
forgecommand status
forgecommand doctor
forgecommand fleet list
forgecommand fleet status
```

`fleet list` shows the imported Fleets and which one is active; `fleet status` and the other Fleet commands default to the active Fleet.

</details>

<details>
<summary><b>A first request</b></summary>

<br>

After the wizard, run one bounded request:

```bash
forgecommand run "Update the README installation example and check its links" \
  --repo example/project \
  --scope README.md \
  --check "python3 -m unittest" \
  --risk LOW \
  --watch
```

`--watch` prints one line each time the plan changes and keeps going until the work finishes or stops for you. Press Ctrl-C to stop watching; the work continues, and `forgecommand objective show PLAN_ID` follows it. Add `--watch-seconds N` to stop watching after N seconds.

`example/project` stands for the repository id that `forgecommand repo list` prints for your project. Run `forgecommand resume` first only if `forgecommand status` shows `Paused: yes`, and `forgecommand workers resume` only if it shows `Workers draining: yes`.

While the service runs, `forgecommand run` (and `forgecommand objective submit`) send the request to the running controller through its control socket, so no stop is needed; `forgecommand repo add --confirm` registers the same way. A controller started by hand without a control socket refuses them with `CONTROLLER_BUSY` and changes nothing: submit the request from the Work page of the dashboard instead.

Replace the file scope and check with values that fit your project. Changed work stops for your review: [Use the Review page](docs/guides/review-page.md) shows how.

</details>

<details>
<summary><b>Offline, upgrade and other install routes</b></summary>

<br>

To install a release bundle offline, add `--bundle DIR --expected-sha256 "<digest>"`, using the digest the bundle build printed. To upgrade, run the installer from the newer release's source or bundle the same way: it installs beside the old release and the wizard offers Upgrade. The [install guide](docs/guides/install.md) covers what you need, the bundle option, a model server on another machine (`--worker`), where the files live, upgrading, and how to remove ForgeCommand. Docker Compose and Kubernetes installs have their own guides: [container](docs/guides/install-container.md) and [Kubernetes](docs/guides/install-kubernetes.md). To build and verify a bundle for a machine with no network, see [Build an offline bundle](docs/guides/offline-bundle.md).

</details>

---

## Your code stays yours

The current release runs in SHADOW mode. It may prepare and verify local commits, but it cannot push, publish, merge into a real default branch, deploy, or change credentials.

ForgeCommand chooses from the local LLMs you have qualified. A cloud model is used for planning and independent review only when you have granted it. Remote publication is manual in this release, and force pushes and destructive history changes are forbidden. Connections are made only to the endpoints, machines, and repositories you configure. Changed work stops for you before it counts as accepted.

ForgeCommand requires Python 3.12 or newer. The source package depends on the maintained `jsonschema` library for contract validation and otherwise favors the Python standard library.

---

## Learn more

- [Install guide](docs/guides/install.md): install ForgeCommand with one command, then the setup wizard. Start here on a new machine.
- [Sign in for the first time](docs/guides/install.md#open-the-dashboard-and-sign-in-for-the-first-time), then [Ask for work](docs/guides/ask-for-work.md) and [Read the Status page](docs/guides/read-status.md): after installing, open Work, send a request, and follow it.
- [Administer ForgeCommand from the command line](docs/guides/administer-from-the-cli.md): accounts, backups, models and the rest of day-to-day care.
- [Documentation map](docs/README.md): the user guides in reading order, then the contracts and reference documents.
- [Known limitations](docs/LIMITATIONS.md): what ForgeCommand does not do today, and what to do instead.
- [Changelog](CHANGELOG.md): a short summary of what changed in each version.

The project's own development records are listed in the [documentation map](docs/README.md) and are not user guidance.

<details>
<summary><b>Deployment options</b></summary>

<br>

ForgeCommand installs on a single host with `./install.sh`, in a container with Docker Compose, or in Kubernetes with Helm, and the same bundles install with no internet access. Each install has its own guide: [one host](docs/guides/install.md), [container](docs/guides/install-container.md) and [Kubernetes](docs/guides/install-kubernetes.md).

</details>

<details>
<summary><b>Security</b></summary>

<br>

The [documentation map](docs/README.md) lists the security model and the other reference documents.

</details>

<details>
<summary><b>Development</b></summary>

<br>

Contributor details are in [CONTRIBUTING.md](CONTRIBUTING.md). Development records and the testing guides are listed in the [documentation map](docs/README.md).

</details>

---

## About

ForgeCommand is made by [ChainFire Labs](https://chainfirelabs.com) and licensed under the Apache License 2.0. See [LICENSE](LICENSE) for the terms, [NOTICE](NOTICE) for the copyright notice, and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for the licenses of the components it bundles or installs.

The ChainFire Labs name and logo are trademarks of ChainFire Labs. The Apache License 2.0 does not grant permission to use them.

Contributions are welcome: read [CONTRIBUTING.md](CONTRIBUTING.md) first. To report a vulnerability, follow [SECURITY.md](SECURITY.md).
