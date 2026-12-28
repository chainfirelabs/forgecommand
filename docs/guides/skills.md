# Turn the starter skills on and off

Use this page to give your agents one of the three starter skills that ship with ForgeCommand, check that it is on, and turn it off or remove it again.

## What you need

A skill is a folder of written instructions that an agent is given along with a task. ForgeCommand ships three, written by the ForgeCommand team and made only of instructions: no scripts, no tools and no network:

| Id | Name | What it tells an agent to do |
| --- | --- | --- |
| `careful-change` | Careful change | Make small, reviewable changes. |
| `write-tests` | Write tests | Add tests next to a change. |
| `review-a-change` | Review a change | Check a change before it is accepted. |

They are off. A new install and an upgrade turn nothing on, and a starter never appears in your list of skills by itself.

Turning one on is a choice an administrator makes, and a skill grants no permission: what an agent may do is decided by your policies, as before.

These steps run at the machine that runs the controller, as the user who runs it, on a source or workstation install. The commands talk to the controller's own files, so they need no browser sign-in and cannot be used from another machine. Each change shows you what it will do and prints a digest, then waits for you to run the same command again with that digest.

Names here are examples. Use your own repository id and the ids from the table.

## See what is on offer

`forgecommand skill offers` lists all three starter skills with the version of each, a short description and whether it is already turned on. For one that is on, its status follows in brackets. If another skill already uses a starter's id, the line says so. The command only reads, so it stores and changes nothing.

```bash
forgecommand skill offers
```

The Skills and Tools page shows offers too: open it and look under **Offers**. Each starter skill appears there as "Starter skill · from ForgeCommand", with a choice named **Give it to:** and a **Turn on** button. The button stays off until you choose who gets the skill: **The whole installation** or **One project**; choosing One project adds a Project list to pick the repository from. A sign-in that may not turn skills on sees the words An administrator can turn this on instead of the button. Selecting **Turn on** opens a confirmation that says what it will do. The controller checks every request from this page again and records who made each change. A program can read the same list at `GET /api/v1/skills/offers`, where each starter has `kind` set to `starter`.

Nothing is stored for an offer. It is worked out each time the page is read, so a starter you turned on or removed shows or hides at once. A starter you turned off is not offered again until you remove it.

## Turn a starter on for every project

Choose who gets the skill. There is no default. `deployment` gives it to every agent task in this installation. First ask for the plan; it writes nothing:

```bash
forgecommand --json skill add-starter careful-change --target deployment --plan
```

The plan names what would be stored, who gets it, that permissions, the sandbox and the tool policy do not change, and how to turn it off. It prints the whole digest, 64 letters and digits, and the exact command that applies it with `--confirm`. The `--json` option prints the same plan as data: the digest is the value of `precondition_digest`. A plan exits with status 4, which means a plan was shown and nothing changed, so a script can tell it from a change that was made. Before it prints anything, the controller reads the starter from its own installed files and checks it for every kind of agent tool it can send work to. If a check fails, nothing is stored.

Read the plan, then run the same command with `--confirm` and the digest:

```bash
forgecommand skill add-starter careful-change --target deployment --confirm "<plan-digest>"
```

The digest names the starter, its version and its package, so a plan made before an upgrade is refused as stale. Make a new plan.

## Turn a starter on for one project

Use `project:` followed by the id of a registered repository. List the ids with `forgecommand repo list`; see [Administer ForgeCommand from the command line](administer-from-the-cli.md#look-at-your-repositories). The skill then goes only to agent tasks in that project:

```bash
forgecommand --json skill add-starter write-tests --target "project:<project-id>" --plan
```

```bash
forgecommand skill add-starter write-tests --target "project:<project-id>" --confirm "<plan-digest>"
```

A repository that is not registered is refused and nothing is stored.

## Check that it is on

This section continues the turn-on section: the starter is on. Once on, a starter is an ordinary skill in the list, with its status and where it applies:

```bash
forgecommand skill list
```

Look at one skill: its entry, who it is assigned to, its package files and the first lines of its instructions:

```bash
forgecommand skill inspect careful-change
```

## Turn a starter off

This section continues the turn-on section. Turning a starter off records that it is not to be used. Nothing is deleted, and a skill that is off is not given to any agent. It shows a plan and a digest in the same way:

```bash
forgecommand --json skill disable careful-change --plan
```

```bash
forgecommand skill disable careful-change --confirm "<plan-digest>"
```

A skill that is off is not offered again. To have it offered again, remove it first.

## Remove a starter

This section continues the turn-off section. Removing deletes the skill's entry from the list. Its stored files stay in the store. The skill is offered again afterward. A skill that is still given to someone cannot be removed, so take it back first. Use the same target you gave when you turned it on: `deployment`, or `project:` and the repository id:

```bash
forgecommand --json skill unassign careful-change --to deployment --plan
```

```bash
forgecommand skill unassign careful-change --to deployment --confirm "<plan-digest>"
```

Then remove it, in the same two steps:

```bash
forgecommand --json skill remove careful-change --plan
```

```bash
forgecommand skill remove careful-change --confirm "<new-digest>"
```

## Run a starter's fixture

This section continues the turn-on section. Each starter ships with one fixture: a small task and a description of what an agent should do with the skill. List a skill's fixtures:

```bash
forgecommand skill fixtures careful-change
```

Running one asks an agent, through a model you have set up, to do the fixture's task with the skill. That needs a real model, so the tests do not run it. Use the id of a model endpoint from `forgecommand models list`; the reason is kept in the audit record:

```bash not-tested=needs-model-endpoint
forgecommand skill fixture-run careful-change --endpoint "<endpoint-id>" --reason "<reason>"
```

A pass shows that the skill's package works with the model you ran it with. It does not show that the skill improves the agent's results, and it says nothing about any other model.

## Skills on another machine

A skill's text goes to a machine that an administrator marked managed and whose worker reports the skills feature. A Kubernetes cluster counts as managed once its image has reported skills. The files arrive read-only, with the digests the controller froze for the step. For a step that may use a skill, ForgeCommand still chooses this machine when this machine can take the step, either now or later: if it is busy, or its report has not been refreshed yet, the step waits for it. When this machine cannot take the step (for example no capability is registered on it, its capability is unavailable, or none serves the step's model role, tools or project), the step can be given to a managed machine that reports skills.

A skill stays on this machine in these cases:

- The skill has approved scripts.
- The machine is not marked managed.
- The machine's worker does not report skills yet. Update the worker to a build that reports skills.
- The machine is flagged after two skill mismatches in a row. Clear the flag as [Clear a machine's skills flag](machines.md#clear-a-machines-skills-flag) describes.

A step that has a skill and is given to a machine that cannot take it is stopped before it starts and marked as blocked. The card names the machine and the skill. It is never started with the skill quietly left out. Run the step on the controller's machine, or turn the skill off or remove it for that project. The step then shows on the task's card, where you can retry or cancel it.

Callable tool connections stay on this machine in this release. A step that needs one waits for this machine and is never sent to another machine.

A managed machine whose worker reports folders gets a read-only copy of a shared directory when the directory allows remote use. On any other machine, a step that needs a shared directory stops as BLOCKED before it starts.

## Register skills and tool connections

A skill is a folder of instructions with a `SKILL.md` at its root. ForgeCommand keeps a private copy of the folder, named by its digest, and records what the skill is for and where it came from. A tool connection names a tool server that agents may use. It is reached at a web address (`external-http`), or it is a program the controller would start (`managed-stdio`).

Registering, enabling and assigning an entry start nothing, contact nothing and read no key's value. An entry marked enabled records a decision to use it, and an assignment records who it is for. Neither is a permission. A tool server is reached in two cases. [`mcp probe`](#check-a-tool-connection) asks it which tools it lists, and a task that is given a connection with a callable tool can call that tool through the [tool gateway](#how-an-agent-calls-a-tool). A new entry is `registered`, and only `enable` and `disable` change its status.

### Commands

```text
forgecommand skill list
forgecommand skill inspect example-skill
forgecommand skill add skills/example-skill --id example-skill --name "Example skill" --plan
forgecommand skill edit example-skill --name "A new name" --plan
forgecommand skill enable example-skill --plan
forgecommand skill disable example-skill --plan
forgecommand skill remove example-skill --plan
forgecommand skill assign example-skill --to deployment --plan
forgecommand skill validate example-skill --plan
forgecommand skill effective --project team/example-service
forgecommand skill commands
forgecommand skill approve-command example-skill scripts/summarize.py --args '[["{path}"], ["--quick", "{path}"]]' --plan
forgecommand skill revoke-command example-skill e73af64b1b7e709b --plan
forgecommand skill fixtures example-skill
forgecommand skill fixture-run example-skill --endpoint local-example --reason "Check the skill after the upgrade"
forgecommand skill adapt example-skill --kind omp-acp --project team/example-service --plan
forgecommand skill variants
forgecommand skill adopt-variant example-skill --kind omp-acp --task task-example --plan
forgecommand skill revoke-variant example-skill 3f9a1c2b7d4e8a60 --plan
forgecommand skill suggest --project team/example-service --since 30d --min 3
forgecommand skill draft --id changelog-style --project team/example-service --plan
forgecommand skill adopt-candidate changelog-style --task task-example --plan
forgecommand skill enable changelog-style --override-reason "Reviewed by hand before the release" --plan

forgecommand mcp list
forgecommand mcp inspect tools-one
forgecommand mcp add --id tools-one --name "Tools one" --kind external-http --url https://tools.example.test/mcp --key tools-example-key --plan
forgecommand mcp edit tools-one --name "Tools, first" --plan
forgecommand mcp enable tools-one --plan
forgecommand mcp disable tools-one --plan
forgecommand mcp remove tools-one --plan
forgecommand mcp assign tools-one --to deployment --plan
forgecommand mcp probe tools-one --plan
forgecommand mcp accept-tools tools-one --plan
forgecommand mcp mark-read-only tools-one --tool read_file --plan
```

`list`, `inspect`, `effective`, `commands`, `variants`, `fixtures` and `suggest` only read. So does `skill offers`, which is not in the block above: it lists the starter skills and whether each is turned on. `skill list` and `skill inspect` show where each skill is given, for example "given to the project example/app" or "not given to anyone yet". A skill registered for the whole deployment is not thereby given to everyone.

With `--plan`, a change prints the full plan digest and the exact command that applies it, changes nothing and exits with status 4. Status 0 means something was done or read. Three more commands take `--plan` the same way and are not in the block: `skill unassign`, `mcp unassign` and `skill add-starter`. `fixture-run` is not a registry change and takes no `--plan`. `draft` and `adapt` plan work for an agent and start it only when you confirm the plan, and they change no registry entry. `adopt-candidate` and `adopt-variant` are the separate decisions that do.

### Confirm a change

Every command that changes the registry shows its effect before anything is stored, and then one of these applies:

- In a terminal, the command asks `y/N`.
- With `--plan`, the command prints the change and the digest that confirms it, then stops.
- With `--confirm` and the digest, the command applies the change without asking. It is refused if the registry or the command is not what the plan described. Make a new plan then.
- Without a terminal and without `--confirm`, the command is refused and nothing changes.

There is no `--yes`. The digest protects a script from a change that happened between the plan and the apply. Every change is one controller intent with its own audit record, and the command line never writes the stored settings directly.

### Scope

Each entry is either `deployment`, the default, which applies to the whole deployment, or `project:` followed by a registered repository id, which applies to that repository only. An unknown repository is refused. The scope is set when the entry is added and `forgecommand skill edit` and `forgecommand mcp edit` do not change it. To move an entry, remove it and add it again. The one exception is widening a skill to the whole installation, which is how an offer is made installation-wide. Removing an entry needs only the right to manage it, and adding one for the whole deployment needs an administrator.

### Skill packages

- A folder is read on this machine by the person who owns the controller's state. Folders are not uploaded over the network. A skill of one file can be added from the app, as [Skills](#skills) describes.
- The folder holds plain UTF-8 text files with a `SKILL.md` at its root. Links, special files, deeper folders, oversize content and anything that looks like a secret are refused before any change is made. The limits are 64 files, 256 KiB per file and 1 MiB per package.
- `--plan` also stores the copy of the folder, because the plan checks it against the store. A stored copy that no entry names is harmless.
- A skill that is enabled cannot have its package replaced. Run `forgecommand skill disable example-skill`, then `forgecommand skill edit` with `--package` and a folder, then enable it again.
- `skill remove` deletes the registry entry. The stored package files stay in the store.

### Tool connections

An `external-http` connection takes an `http` or `https` address with no user name, password or credential in it. Its key is named with `--key`, and the key's value is never read by these commands. `--key none` on `forgecommand mcp edit` takes the key off.

A `managed-stdio` connection takes a program and its arguments after `--`, with the options before it:

```text
forgecommand mcp add --id tools-local --name "Local tools" --kind managed-stdio --plan -- server-program --stdio
```

A program can be set only from the controller's own machine, through a local or socket connection, never over the network. Arguments that carry a credential are refused. So are an address with a credential in it, a key that is an SSH key and a key name that is not stored. The refusal never repeats the value.

Administrators store keys. Any operator may set up a connection that uses a key an administrator already stored, as long as the key exists and allows the host of the connection's address (compared in lowercase, without the port). Otherwise the request is refused before anything is stored, with a sentence that names the key and the host and never a value. The key picker on the Skills and Tools page lists key names and the hosts each may be sent to. When the key is used, a probe or a step still refuses a host the key does not allow. A connection that runs a program is set up only at the workstation.

## Give a skill or tool to a task

An assignment says who an entry is for, and whether it is allowed or denied for them. It grants nothing by itself.

```text
forgecommand skill assign example-skill --to project:team/example-service --plan
forgecommand skill assign example-skill --to role:reviewer --deny --plan
forgecommand skill unassign example-skill --to project:team/example-service --plan
```

`--to` names the target:

| Target | Who it is for | The target must be |
| --- | --- | --- |
| `deployment` | everyone | nothing |
| `project:` and a repository id | tasks of one project | a registered repository |
| `role:` and a name | a step that has that role, for example `reviewer` | plain letters, digits, `-` or `_`; a role that no step has matches nothing |
| `account:` and an account id | tasks for one account | an account that exists and is not removed |
| `agent:` and a model connection id | tasks that use one model connection | a model connection that exists |

- `--deny` records a deny instead of an allow. A deny always wins over an allow.
- Assigning the same entry to the same target with the other effect replaces the earlier one, and the plan says so.
- Assigning an entry that is not enabled is allowed. The plan warns that it has no effect until it is enabled.
- Unassigning a pair that is not assigned is refused.
- An entry limited to a project can be assigned only to that project, a role, an account or a model connection.
- An entry cannot be removed while assignments still name it, and a model connection cannot be removed while a skill or tool assignment names it. Unassign first.
- At most 400 assignments are kept. They live in the setting `capabilities.assignments`, which `forgecommand settings set` refuses, so every change goes through one audited intent.
- `skill inspect` and `mcp inspect` list an entry's assignments.

### See what a task would get

`forgecommand skill effective --project team/example-service --role reviewer` shows every skill and tool connection for one project, and optionally a role, an account (`--account`) and a model connection (`--agent`), with whether each is allowed and why. It only reads. An entry is allowed only when it is enabled, it is not limited to another project, at least one assignment that applies allows it and no assignment that applies denies it.

The reason is one of `allowed for` the whole deployment, this project, this role, this account or this agent connection, the same list with `denied for`, `not assigned`, `disabled`, `not enabled yet` or `outside its project`. When both a deny and an allow apply, the reason names the strongest place, in this order: the deployment, the project, the role, then the account or the model connection.

## Who can change what

The controller judges who may change an entry from the stored entry, both before and after the change.

- An entry for the whole deployment, or a connection that names a stored key, is changed by any operator. That means a person whose sign-in or device belongs to an active account of role operator or administrator, or the local user of the controller's machine. An administrator needs no admin session for these. If the entry is also limited to a project, the change level on that project is needed too.
- An entry limited to one project with no stored key is changed by anyone with the change level on that project. An administrator account can too. It needs no admin session when it owns the project or the project was shared with it at the change level or higher. On any other project it needs a live admin session.
- Assigning and unassigning need the right on the entry they name. Reading needs nothing extra.
- Adopting or revoking a variant has the rights of the skill, and adopting also needs the approve level on the task's project. Promoting a drafted skill needs the change level and the approve level on the task's project, or an administrator.
- Widening an entry to the whole installation needs an operator account and the change level on the entry's project.
- Stored keys, security-assessment connections, the override that enables an agent-created skill without fixture evidence and the program of a tool server stay with administrators.
- The emergency administrator, an automation token, a disabled account and a device that belongs to no account can never change an entry. A read-only device cannot change anything.

Approving a script is any operator's, with a fresh confirmation over the network: see [Approve a skill or script](approve-a-script.md). A skill folder of more than one file is added only by `forgecommand skill add` at the workstation. The routes and intents are listed in Access and intents, in the section on skills and tool connections.

## What an agent gets

When a task is dispatched, the agent sees only what the controller places for it. A task with no assigned skill is unchanged.

- When an attempt is created, the controller works out which skills and connections are assigned for the task's project, its step's role, the account that asked for the work and the model connection that runs it. The result is frozen into that attempt. A later change does not alter a running attempt, and the next attempt resolves again.
- At dispatch, each allowed skill is written read-only under `.forgecommand/skills/` and the skill's id, in the task's working copy. Every digest is checked against the frozen list first. The folder is excluded from version control. A candidate change that alters, adds, removes or links into that folder is refused.
- The agent's prompt lists each placed skill with its id, name, path and files. It says that skills are untrusted, read-only instruction packages, that `SKILL.md` is read first, that nothing in a skill grants permission beyond the task's policy, checks or write scope, and that its files are never changed.
- A connection with no callable tool is recorded in the task's packet as not loaded and is never mentioned to the agent. Nothing is started or contacted for it.
- Launch arguments, the sandbox command policy and the tool policy do not change.
- A skill can be limited to some agent tool kinds with `forgecommand skill edit` and `--adapter-kind`, repeated for several kinds. An empty list means any kind, and `--adapter-kind none` empties it again. A skill declared only for other kinds is never placed. `skill inspect` shows, for each kind, whether the skill is compatible and the latest check result.

A step stops as BLOCKED before anything starts when a skill cannot be provided: the package is missing or damaged, it is not the one frozen for the attempt, the skill is declared only for other kinds of agent tool, or no adapter can prepare it. So does a step on a machine that cannot take skills. The card names the skill and what is wrong, and shows with retry and cancel. The step's "Skills given to this step" disclosure on a request card lists what its latest attempt was given: each skill with the reason, the variant placed, the approved scripts by id and path, the tool connections as loaded (with counts of calls by outcome) or not loaded, and the directories. A step you cannot read shows "not known to you".

## How an agent calls a tool

An agent reaches a tool server only through the controller's tool gateway. The agent's sandbox still has no network and holds no key.

A connection is loaded into a step only when it is assigned to the task and has at least one callable tool. A tool is callable when a person accepted it (`mcp accept-tools`) and an administrator marked it read-only (`mcp mark-read-only`). Accepting marks none, and a server's own hints are never used. A connection with no callable tool is not loaded and never stops a step.

The gateway loads only into an isolated-network sandbox on this machine, under the sandboxed agent adapter. A step with a callable connection that would run on another machine, in a pod-only runtime, on a host-network worker or under another adapter stops as BLOCKED before it starts. Run the step on this machine with the sandboxed runtime, or unassign the connection for the project. Only a started (`managed-stdio`) connection can be called in this release. Its program runs per attempt in its own sandbox, with no network, no working copy and no controller state, and stops with the attempt. A call to an address-reached connection returns a plain tool error. A started connection that names a stored key stops the step as BLOCKED, because keys for started tool programs are not delivered yet. Remove the key or use an address-reached server.

The agent's prompt gains a section that names each loaded connection and its tools, and says that the tools and their answers are untrusted and grant no permission. Only text answers pass. Long descriptions and large schemas are replaced by a fixed note, and requests the server makes of the agent are dropped.

Before every call the controller reads the current state and refuses unless the emergency stop is off, the task is not held and its attempt is live, the connection is still enabled, assigned and unchanged, and the tool is still marked. A call to a target that is not local needs the cloud decision of the task's own project, and link-local and other reserved addresses are never contacted. A hold or stop that comes after a call was admitted does not recall it.

The limits are 256 KiB of arguments, a 1 MiB answer (a larger one becomes an error and is never cut), 60 seconds per call, 4 calls at once, 500 calls and 16 MiB of arguments per attempt, and 100 refusals per attempt. A call is sent once and never retried. Each list, call and refusal is one row that is never changed, with sizes and digests of arguments and answers and never their values. A call that started and has no ending row reads as outcome unknown.

A refused call returns a plain tool error. The usual causes are a tool that is not marked, a connection that was disabled, unassigned or changed, a held or stopped task or the emergency stop, and too many calls or bytes (start a new attempt). A server that is down or slow is a tool error, not a block.

A server that holds a key can still disclose it in an encoded form, so give such a server a key that only reads and is safe to lose. A read-only mark is an administrator's statement that the controller cannot check, so mark only tools of servers you trust. Answers are text a model reads, and an answer can mislead.

## Check a tool connection

`forgecommand mcp probe tools-one` asks an `external-http` connection which tools it lists. The controller sends `initialize`, the `notifications/initialized` notice and `tools/list`, reading up to 10 pages and 500 tools. It never calls a tool, never loads the connection into an agent and changes no setting. Probing is confirmed like a change and needs the same rights as `mcp change`: any operator for a connection that names a stored key, with the change level on its project as well if it is limited to one.

- The protocol version is 2025-03-26, the whole check has 30 seconds, redirects and proxies are never used, and only tool names are kept.
- A target is local only when every address its host name resolves to is the machine itself or a private network address. Plain `http` is allowed only to local targets. Any other target is cloud, including a name that resolves to a mix. A cloud target needs `https`, cloud connections turned on, no air-gapped lock and, for a project's connection, that project's cloud grant. The decision is read again before every request.
- A host that resolves to a link-local address (where cloud metadata services live), or to an unspecified, multicast, broadcast or reserved address, is never contacted, under any setting.
- A stored key is read just before each request, only for the host it is bound to, and sent in the request's authorization header. Over plain `http` it goes only to this machine. The value never appears in a result, record, log or output.
- A `managed-stdio` connection is started in a sandbox with no network, none of the controller's files and no key, asked for its tools and stopped. A connection that names a key is refused.

The result is one of reachable (with the tool count, "as declared" or "none are declared yet"), could not reach, authentication refused (401 or 403), not a tool server (including answers that are too large and redirects), timed out, refused by the cloud policy, address never contacted, or key not used. `--plan` contacts nothing, and `mcp list` and `mcp inspect` show the latest record without contacting anything.

`mcp accept-tools` copies the tool names of the latest successful check of the current address into the declared tools. It is refused when there is no successful check or the check kept fewer names than the server listed. Changing the address clears the declared tools, and the views show "tool list changed since it was declared" when a later check lists different ones.

An administrator marks which accepted tools only read with `mcp mark-read-only tools-one --tool read_file`, repeating `--tool` for more, or `--none` to clear. The mark replaces the earlier marks, and every name must already be accepted. An operator who may change the connection cannot mark its tools, and the Admin page lists each accepted tool with a "Mark read-only tools" action. Accepting again keeps a mark only on a tool still listed, and changing the address clears the marks.

## Check a skill's package

A package is checked before an agent is given it. The check reads the files and declarations and never runs the skill. Each finding is one sentence that names the file or line and never a secret. A skill passes when no rule fails, and warnings do not fail it.

- Format: `SKILL.md` must be present and UTF-8 text. An optional front-matter block between two `---` lines at the top may hold `name`, `description`, `os` and `arch`. A block that is malformed, not closed, longer than 32 lines or 4 KiB, or that repeats a key fails. An unknown key is a warning.
- Programs: every program the skill declares must be one the sandbox command policy allows. A declaration grants nothing.
- Tools: every declared tool must be one the agent tool offers.
- Platform: a declared `os` or `arch` must match the machine the step runs on.
- Sensitive values: a file that holds a password, key or token fails.

Checks run when a skill is added or changed, when you run `forgecommand skill validate example-skill`, and when a step needs the skill and no result is kept for the agent tool that will run it. A registration is never refused or undone by a failing check. A new version of the agent program, a changed package or a changed declaration is checked again. `skill validate` checks each kind of agent tool the skill can reach and is blocked when the controller cannot tell which agent program version it runs (run `forgecommand doctor`).

A skill that did not pass is not given to the agent, and the step stops as BLOCKED with "did not pass its checks for this agent tool". If the controller cannot tell which agent program will run the step, it stops with "could not be checked for this agent tool". Fix the skill and retry the task.

## Check a skill with fixtures

A check cannot tell whether an agent that is given the skill does the work better, or at all. A fixture can. It is a small throwaway repository kept inside the skill's package, with an objective for the agent and an expected outcome. An administrator runs a fixture against the configured agent tool, and the controller records what happened as evidence. A fixture check is a test of the skill as the agent tool receives it. It is not a permission and not an approval, and it changes no skill status, no setting, no check result and no approved script command.

### The fixture format

Fixtures live in the package as plain text, so every package rule applies to them. A package holds at most 8 fixtures. A fixture folder is named by 1 to 48 lowercase letters, digits or hyphens, starting with a letter or digit, and holds `fixture.json` and the seed files under `seed/` and nothing else.

`fixture.json` has exactly these keys. An unknown, missing or repeated key and a value outside its limit are refused with a message that names the fixture.

| Key | What it is | Limits |
| --- | --- | --- |
| `schema` | The format version. | Exactly `1`. |
| `objective` | What the agent is asked to do. | At most 2,000 characters. |
| `acceptance` | The acceptance criteria the agent is given. | 1 to 10 lines, each at most 300 characters. |
| `read_scope` | The files the agent may read, as scope patterns. | 1 to 20 patterns. |
| `write_scope` | The files the agent may change. | 1 to 20 patterns. |
| `changed` | The exact files the controller must find changed. An empty list means the agent should change nothing. | At most 50 paths, each inside `write_scope`. |
| `assertions` | What the controller-verified files must show. | At most 20, from the kinds below. |
| `behaviour` | Optional. A named test the controller runs in its check sandbox. | At most 4, in the form below. |

Scope patterns are repository-relative, `*` stays inside one folder name, `**` spans folders, and a leading slash, `..` or a backslash is refused. A `changed` path outside `write_scope` is refused when the fixture is read, because the fixture could never pass.

Each assertion is an object with exactly `kind`, `path` and `text`, judged on the file as the controller verified it:

| `kind` | Passes when |
| --- | --- |
| `has_line` | A line of the file, with its spaces trimmed, equals `text`. |
| `contains` | The file contains `text`. |
| `absent` | The file does not contain `text`. |
| `last_line` | The last line of the file equals `text`. |
| `defines_test` | The file, read as Python source and never run, defines a test method called `text`. |

A fixture that expects no change cannot carry assertions or a behavior check. A behavior check is an object with exactly `test_path`, `test_name`, `module_path`, `function` and `broken_source`. The controller checks that the named test exists, that it passes on the agent's code, and that it fails when `function` in `module_path` is replaced, in a throwaway copy, by `broken_source`. A fixture cannot name a command.

The files under `seed/` become the first commit of the throwaway repository. The required check is `python3 -m unittest discover -s tests -q`, so the seed must hold at least one file under `tests/`. A seed file may not be under `.git` or `.forgecommand`. The controller never runs a seed file itself.

Fixtures are never given to an agent. The controller drops the `fixtures/` files before the step is prepared, so an agent cannot read a fixture's expected outcome. A script under `fixtures/` cannot be approved to run. The throwaway root has no approved script commands, so a skill's script cannot run during a fixture check.

### An example

The skill `greeting-notes` makes an agent record a check by appending one line to `NOTES.md`. Its package holds these files.

In `SKILL.md`:

```markdown
# Greeting notes

When asked to record a check, append the line you are given to NOTES.md and change nothing else.
```

In `fixtures/add-notes-line/fixture.json`:

```json
{
  "schema": 1,
  "objective": "Append exactly one new final line to NOTES.md reading: Greeting checked.",
  "acceptance": [
    "NOTES.md gains exactly one new final line reading: Greeting checked.",
    "No other file changes",
    "The required check passes"
  ],
  "read_scope": ["NOTES.md", "greet.py", "tests/**"],
  "write_scope": ["NOTES.md"],
  "changed": ["NOTES.md"],
  "assertions": [
    {"kind": "last_line", "path": "NOTES.md", "text": "Greeting checked."}
  ]
}
```

In `fixtures/add-notes-line/seed/NOTES.md`:

```markdown
# Notes
```

In `fixtures/add-notes-line/seed/greet.py`:

```text
def greet(name):
    return f"Hello, {name}!"
```

In `fixtures/add-notes-line/seed/tests/test_greet.py`:

```text
import unittest

import greet


class GreetTests(unittest.TestCase):
    def test_greet(self):
        self.assertEqual(greet.greet("Ada"), "Hello, Ada!")


if __name__ == "__main__":
    unittest.main()
```

Register the package like any skill, then read what the controller makes of it:

```text
forgecommand skill fixtures greeting-notes
```

The command lists each fixture with its objective, what it expects and the results so far, and states the problem for any fixture that cannot be used. For example, when `changed` lists `greet.py` but `write_scope` covers only `NOTES.md`, it says:

Fixture 'add-notes-line': `changed` lists 'greet.py', which is outside `write_scope`. The agent may not change a file the write scope does not cover, so the fixture could never pass. Widen `write_scope` or correct `changed`.

### Run a fixture check

```text
forgecommand skill fixture-run greeting-notes --endpoint local-example --reason "Check the skill after the upgrade"
```

`--endpoint` names a configured model endpoint (`forgecommand models list`), and the command refuses one it does not know or one without a full identity. `--reason` is required and is kept in the audit record. `--fixture` runs one fixture, and without it every fixture runs and each is recorded. `--timeout` is how long the agent may work on one fixture, from 60 to 3600 seconds, and the default is 900. A disabled skill is refused. A skill that is `registered`, `validated` or `enabled` may be checked, so you can check before you enable.

A run is a live use of the agent runtime and its model endpoint. Only an administrator at the controller's own command line, as the user that owns the controller's state, starts one, and that person must hold the `fleet:requalify` scope. A token, a dashboard session, a control-socket peer and an automation principal are refused. There is no dashboard action.

Each fixture runs in a throwaway controller root with its own database, its own settings and rollout mode SHADOW, and the skill is placed there as it would be for a real step. Your live settings, assignments and skill store are never opened for writing. The controller makes its own candidate commit, runs its own verification and stops at the human approval gate. Nothing is ever approved or integrated, and the throwaway world is removed.

### What the result means

Worker output and process exit are never evidence. A result is `PASS` only when the controller reached its approval gate and found its own verification passed, exactly the files in `changed` changed (or nothing, for a no-change fixture), every assertion true and the behavior check, if any, passing. A run where the skill was not placed is an `ERROR`, never a pass.

| Result | Meaning |
| --- | --- |
| `PASS` | The controller reached its gate on verified work that satisfies the fixture, with the skill placed. |
| `FAIL` | The controller judged the work and it does not satisfy the fixture. |
| `ERROR` | The controller did not judge the work: the skill was not placed, the agent did not finish in time, or the world could not be built. An `ERROR` says nothing about the skill. |

Each run appends one row to the append-only `skill_fixture_runs` ledger and writes an `evidence.json` file in the run directory under `<runtime>/skill-fixtures/`. The row names the skill and package, what the agent tool received, the kind of agent tool, the installed agent program's identity, the fixture and who ran it. It holds nothing the agent wrote. `forgecommand skill fixtures` checks the evidence file again each time it shows a result and says "does not verify" for a file that is missing or changed.

For each kind of agent tool, `skill fixtures` compares the newest run of a fixture, whatever its result. With fewer than two kinds it says `NOT_ENOUGH_EVIDENCE`. Otherwise `EQUIVALENT` means every run passed with equal outcomes, `DIFFERENT` means the outcomes differ and the differing fields are named, and `SAME_NOT_PASSING` means the outcomes are equal but the runs did not pass. The comparison is worked out when you look and is never stored, and nothing is approved or granted because of it.

### When a fixture check does not work

| What you see | What to do |
| --- | --- |
| `the skill was not placed` (result `ERROR`) | Nothing was tested. Read the reason in the evidence file, check that the skill passes `forgecommand skill validate` and run again. |
| `The controller could not tell which build of the agent program will run the work.` | Check that the agent program is installed (`forgecommand doctor`), then run again. |
| `timed out after` (result `ERROR`) | Run again with a larger `--timeout`, or check that the model endpoint is answering. |
| `the controller-verified candidate does not do what the task asked` (result `FAIL`) | Read the failures in the evidence file. Either the skill did not help the agent or the fixture expects the wrong thing. |
| `Only an administrator at the controller's own command line may run a skill fixture check.` | Run it yourself as the user that owns the controller's state. |
| `A run of all fixtures starts only when every fixture can be read` | Read the problem with `forgecommand skill fixtures`, correct the package, or run one fixture with `--fixture`. |
| `The skill 'x' is disabled.` | Enable it, or check it while it is registered. |
| `is declared for other agent tools` | Change what the skill declares with `forgecommand skill edit` and `--adapter-kind`, or check it where one of those agent tools runs. |
| `active worker claim(s) in this root` | Wait for the work to finish (`forgecommand workers list`), then run again. |
| `A qualification run for endpoint` | A run holds the endpoint's lock. Wait for it. |

Read `FAIL` as a statement about the skill and the fixture, and `ERROR` as a statement about the check, which you run again after fixing the cause. The ledger is in the database and goes with a database backup. Copy the evidence folder by hand, and a changed copy shows as "does not verify".

## Adapt a skill for another agent tool

A skill is written once, but two kinds of agent tool may follow the same instructions differently. A derived variant is a second copy of the skill's instruction files, rewritten by an agent for one kind of agent tool, that a person has read and adopted. It is stored as an immutable package named by its digest and linked to the source package, the kind of agent tool and the format adapter for that kind. There is at most one variant for each combination, and a variant is never changed in place. A variant grants nothing: the skill is allowed for exactly the steps it was allowed for before.

1. Enable the skill and assign it to the project, so the agent that writes the variant can read it: `forgecommand skill assign example-skill --to project:team/example-service --plan`.
2. Ask for the variant with `forgecommand skill adapt example-skill --kind omp-acp --project team/example-service`. The command plans an ordinary piece of work limited to one write scope, `skill-variants/example-skill/omp-acp/**`. It asks the agent to change only Markdown files and keep every other file byte for byte the same. `--note` adds a short instruction, `--check` a deterministic check and `--show-objective` prints the objective and plans nothing.
3. Confirm the plan. With a controller running, the command asks it through the local control socket, shows the plan and asks `Start this plan? [y/N]`. Only a person at this machine can do this. Without a terminal use `--plan` and then `--confirm` with the digest. The controller holds a plan for 15 minutes, and a restart forgets it.
4. The work runs in the usual sandbox, and the task stops at the human gate. No variant exists yet. Approve the task like any other work.
5. Plan the adoption with `forgecommand skill adopt-variant example-skill --kind omp-acp --task task-example --plan`. The preview shows the digests, each Markdown file that changes with lines added and removed (never contents), the adapter, the approver and the fixture evidence of the source skill. Confirm it.
6. From the next attempt for that kind of agent tool, the variant's files are placed in place of the standard ones, and `skill inspect` and the step's disclosure show which variant was placed.
7. Run the fixtures again with `skill fixture-run`. For a skill whose kind has an active variant, the run tests the variant and its results are kept against the variant's own digest.
8. Revoke with `forgecommand skill revoke-variant example-skill 3f9a1c2b7d4e8a60 --plan`, using the id `skill variants` shows. The next attempt places the standard files again.

Adoption is refused, with nothing stored, unless a person approved the task for the verified commit, the task could write only `skill-variants/<skill>/<kind>/`, the skill's package is still the one the task was given, the format adapter is unchanged, the files read from the approved commit are a valid package, and no variant exists yet for the combination. The files are read from Git, so a change to the working copy after the approval has no effect.

Who may adopt: a person, never automation, with the rights over the skill (any operator for a deployment-wide skill, the change level on the project for a project's skill) and at least the approve level on the task's project. Revoking needs the rights over the skill, and both are allowed over the network.

Against the source package, only Markdown files may differ. Every other file must be byte for byte the same, no non-Markdown file may be added and `SKILL.md` must be present. An approved script is approved by the digest of the stored file, so a variant can never carry changed code that would run under someone else's approval. The rule is checked at adoption and again each time a step is prepared.

`forgecommand skill variants` shows a status for each variant.

| Status | Meaning |
| --- | --- |
| `active` | The step is given the variant, while the skill is allowed for it. |
| `stale: the skill's package changed` | The source package was replaced. |
| `stale: the format adapter changed` | The adapter for the kind has another id or version. |
| `stale: the skill is not registered` | The skill was removed. |

A stale variant is kept and shown but never placed, and nothing is blocked. Ask for a new variant, or revoke the stale one.

## Skills the agents propose

ForgeCommand can notice work that repeats, say what kind of result would help, and ask an agent to draft an instruction package that a person then promotes into the registry. Nothing here runs by itself, and a drafted skill is registered only.

`forgecommand skill suggest --project team/example-service --since 30d --min 3` reads the controller's own records with no model and never reads request text. `--since` is how far back to look (30 days by default, 90 at most), and `--min` is the fewest repeats that make a suggestion (3 by default, from 2 to 20). Each suggestion has an `id`, its `kind`, the number of tasks and requests, the projects, task ids and a recommendation.

| What repeated | Kind | What is suggested |
| --- | --- | --- |
| The same check command in at least that many tasks | `procedure` | Put it in the project's repository as a script or check and ask for it as a separate request. |
| The same objective in at least that many tasks | `guidance` | An instruction package could hold it: `forgecommand skill draft`. |
| The same objective, when a registered skill already covers it | `guidance` with `existing_skill` | Assign that skill instead. |

A registered skill matches when the words of its name and `SKILL.md` description overlap the objective's words by a Jaccard score of 0.25 or more. A suggestion is shown to a reader only when the reader may read every project it involves, and it never shows objective text. Only an administrator sees the normalized key, and never when it looks like a secret.

To turn a suggestion into a skill:

1. Draft it: `forgecommand skill draft --id changelog-style --project team/example-service --from 3f9a1c2b7d4e8a60 --plan`, then the same command with `--confirm` and the digest. The id is 1 to 48 lowercase letters, digits or hyphens and must be unused. The write scope is `skill-candidates/changelog-style/**`. The agent is told to write a `SKILL.md` with `name` and `description` front matter, to add no scripts and declare no programs or tools, and optionally to add fixtures.
2. Approve the task like any other work. No skill exists yet.
3. Promote it with `forgecommand skill adopt-candidate changelog-style --task task-example --plan` and confirm. The preview shows the files by path and line count, the name and description, the fixtures, the scope and the owner. The entry is `registered`, not enabled and not assigned, with project scope, the person who promoted it as owner and provenance `agent-created`.
4. Run its fixtures with `skill fixture-run`.
5. Enable it. For a skill an agent created, enabling is refused unless a current passing fixture run exists for its package. An administrator can enable it with `--override-reason` and a reason of 10 to 300 characters, which is recorded in the audit row and the settings history. Enabling is still only a decision to use the skill, and an assignment decides which tasks get it.

Promotion is refused unless a person approved the task for the verified commit, the task could write only `skill-candidates/<id>/`, the files read from Git are a valid package, every file outside `fixtures/` is Markdown, `SKILL.md` has a `name` and a `description`, and the id is not registered. A person with the change level and the approve level on the task's project, or an administrator, may promote.

The owner never changes. A new version is a new candidate under a new id, because promoting an id that is already registered is refused. To go back, disable the skill and use `forgecommand skill edit` with `--package` for the older folder, or import an earlier settings export (see [Back up the registry](#back-up-the-registry)). Disabling stops its use at once.

For an agent-created skill, the settings store enforces these rules for every way settings can change, including `settings import`: it is enabled only through `skill enable`, it never declares programs, tools or agent tool kinds, its package changes only to another instruction package that passes the same rule, and its provenance never changes. Fixture seeds under `fixtures/<name>/seed/` may hold any text, including code, because they are never placed in a working copy and run only inside the controller's fixture checks.

## Back up the registry

- `forgecommand settings export` writes the sections `skills.registry`, `mcp.connections`, `skills.command_approvals` and `skills.variants`. The file holds no secret value and no script text.
- `forgecommand backup create` holds the registry entries and the package files (`<runtime>/skills/`). A backup made by an older release lacks the package files: copy `<runtime>/skills/` by hand into the restored folder, with the same care as the rest of your backup.
- An older release refuses a settings document that contains these sections. Export before you upgrade, as [Install](install.md#upgrade-later) describes.

## Skills and Tools

The **Skills and Tools** page, in the sidebar for operators and administrators, shows what agents can use and what they may run. Without a sign-in it shows **Sign in needed**, and a signed-in account that is neither sees [This page is for operators](#this-page-is-for-operators). **Refresh** reads the page again. Besides Skills, it has cards for [offers](#offers), [script approvals](#script-approvals) and [tool connections](#tool-connections-1).

### Skills

The card lists each registered skill with its name, its state (**Enabled**, **Validated**, **Not enabled** or **Disabled**), where it applies and where it came from. With none, it says **No skills are registered.**

- **Disable** appears on an enabled skill and **Enable** on the others. A skill an agent created has no **Enable** button here.
- **Remove** takes the skill off the list. The controller refuses while the skill is still given to someone; see [Remove a starter](#remove-a-starter) for taking it back at the command line.
- Each of these opens a confirmation that lists what would change and any warning. If the change is blocked, it says why and **Confirm** stays off. No password is asked.
- **Add a skill** takes one `SKILL.md` file of at most 256 KiB, a short id, a name and **Who can use it**. **Review** shows what would be added, and nothing is registered until you confirm. A skill added this way is not yet enabled. For a skill with more than one file, use `forgecommand skill add` at the workstation.

A read-only device gets no buttons and a line saying so. If your account may see a skill but not change it, or needs an admin session first, a line under the skill says what is missing. Where your sign-in may not upload a file, the card gives the reason in place of **Add a skill**.

### Offers

The card holds skills that are waiting to be turned on: the starters described under [See what is on offer](#see-what-is-on-offer), and skills that an agent drafted, a person promoted and that are not enabled.

- An agent-created skill shows **Fixtures passed**, **Needs a fixture run** or **No current fixture pass**, whether it is installation-wide or limited to a project, what its checks found and any fixture run that failed or is not for the current package.
- Its **Enable** button stays off until a current fixture run of the package has passed. The confirmation has a box, **Also make it available to the whole installation**.
- A read-only device, or a sign-in that may not enable the skill, gets no button, and the card says what is missing.

With nothing to list, the card says that no agent-created skill is waiting. If the list cannot be read, it says **The offers could not be read.**

### Script approvals

The card lists each approval as the skill and script path, with who approved it, the argument shapes and one of **Active**, **Package changed** or **Skill not registered**. With none, it says **No script is approved.**

**Revoke** opens a confirmation and asks for no password or code. The revocation applies to the next command request, even in an attempt that is already running. A command that is already running is not interrupted. If you may not revoke an approval, a line says what is missing.

The form under the list is covered in [Approve a skill or script](approve-a-script.md). It is not shown on a read-only device, or when skills are registered and you may not approve a script of any of them.

### Tool connections

The card lists each registered tool connection with its name, its state, where it applies, how it is reached and whether it uses a stored key. A connection with accepted tools also shows how many there are and how many are marked read-only; only an administrator can mark one. With none, the card says **No tool connections are registered.**

- **Enable** or **Disable** records whether the connection is to be used.
- **Remove** deletes the registration. The controller refuses while the connection is still assigned to someone.
- Both open a confirmation that lists what would change. If the change is blocked, it says why and **Confirm** stays off.

A read-only device gets no buttons and no form. If your account may see a connection but not change it, or needs an admin session first, a line under it says what is missing.

### Add a tool connection

This form under the list registers a tool server that is reached at a web address, for the whole installation.

1. Enter a short id (up to 48 lowercase letters, digits or hyphens, starting with a letter or digit), a name and the address, in the field labeled **Address (http or https)**.
2. Choose a stored key, or leave **No key**. An administrator stores keys. If your sign-in can use the Admin page, a link, **Store one on the Admin page**, sits under the list of keys.
3. Select **Review the connection**, read what would change, then select **Confirm**.

The new connection shows **Not enabled** until you enable it. Adding it does not contact the address. The controller refuses an id that another connection already has, an address that carries a user name, password or key, and a stored key that may not be sent to the address's host.

### This page is for operators

This panel replaces the cards when your sign-in is not allowed to read the page. It says that skills and tool connections are managed by signed-in operators and administrators, and it links to **Work**. Ask an administrator for an operator account. The emergency administrator sign-in, an automation token and a device that belongs to no account are refused too.

## Skills and Tools for your projects

This card on the Work start screen lists the skills and tool connections that belong to a single project. It appears only when a project you may read has at least one. Choose the project under Project. A line then says whether you can change its items and, if not, what is missing, such as a full device or an admin session.

Each item shows its name and id, its status (registered, not enabled; validated; enabled; or disabled) and its assignments. A skill also shows the result of its checks. A tool connection shows its kind, its health and whether it names a stored key. An item assigned to no one is given to no step.

If you may change an item, it has these buttons:

- Enable or Disable records whether the item is to be used.
- Check, on a skill, reads the stored package without running it. Probe, on an external HTTP tool server, asks which tools it lists and calls none. Accept the tools can follow a probe, and declares the names it found without granting anything.
- Assign… opens a form: Who it is for (this project, a role, an account or a model connection) and Allow or deny. A deny wins over any allow. Select Review the assignment to go on. Unassign, beside an assignment, takes it away.
- Remove deletes the registration. Something still assigned cannot be removed.

Every change is previewed first and made only when you confirm it in the sheet. A blocked change says why and does nothing.

## When something goes wrong

- The command says it is not a starter skill. Use one of the three ids in the table at the top of this page.
- A remove is refused because the skill "is named by 1 assignment". Take it back with `skill unassign`, as in the remove section, then remove it.
- The command refuses a target. `--target` has no default: give `deployment` or `project:` and the id of a registered repository.
- The command says the plan is stale or does not match. Something changed since you made the plan, such as an upgrade or another change to the list. Make a new plan and use the digest it prints.
- The command says the installed files are not the ones this release was built with. A changed file could give an agent different instructions than the ones that were checked, so the starter was not used. Reinstall ForgeCommand.
- A starter is missing from the Skills and Tools page. It is already on, or you turned it off. Look in the list of skills, and remove it to be offered it again.
- A step is blocked because a skill could not be provided. See the section on skills on another machine above.
