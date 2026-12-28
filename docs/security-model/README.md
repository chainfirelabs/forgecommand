# Security model

ForgeCommand treats repository files, issue text, logs, test data, model output, worker output, and runtime status as untrusted input. Authority comes only from controller policy and immutable controller records.

## Main boundaries

- **Controller truth:** SQLite is authoritative. Only controller services may change task or orchestration state.
- **Worker scope:** a worker receives one attempt, one worktree, explicit readable and writable paths, allowed tool classes, required checks, and a deadline.
- **Model eligibility:** a healthy endpoint is not enough. The exact model, harness, configuration, hardware profile, role, risk ceiling, and tools must have fresh qualification evidence.
- **Verification:** worker `SUCCESS`, OMP completion, and process exit status never mean acceptance. Deterministic checks and controller lineage verification come first.
- **Review:** a model cannot approve its own work. Changed candidates require independent review and human approval.
- **Publication:** SHADOW mode never pushes, publishes, opens or changes a pull request, merges into a real default branch, deploys, or changes credentials.

## Worker containment

The controller-owned Agent Client Protocol (ACP) path launches OMP with a bounded filesystem and terminal mediator. Every allowed write or command uses a one-time, identity-bound decision. Unknown tools, malformed messages, path traversal, symbolic-link escape, `.git` writes, network operations, compound shell commands, changed request replays, and out-of-scope files fail closed.

### The worker's view of its files

The worker sees `/workspace` as a read-only directory that the controller keeps for that one attempt. It is never the candidate worktree. At launch the controller copies into it exactly the files the immutable read scope selects (never `.git`, never links), plus every file the task may write, so the worker can always read back its own changes. It lives on disk in the controller's runtime directory (`views/`, private to the controller's user, never memory-backed). The worker cannot write to it.

A file write still needs its one-time, identity-bound approval and still lands only in the worktree, by an atomic replace through no-follow directory descriptors. Once that has succeeded, the controller process updates its copy in the view the same way, so the worker's own read, list, search and edit tools see the new or rewritten file. If the copy cannot be updated, the stale file is removed from the view instead of being served, and if that also fails the write is reported as an error in plain words (the file itself is already safe in the worktree). The controller never reads the view: verification, candidates and recovery read the worktree only. The view is removed when its run is finished and its worker proven gone, and removing it never touches the worktree.

A worker can run only the checks its task lists, exactly as written; any other command (for example `python3 --version`) is refused. For that reason a plan whose step changes files but lists no check is sent back to the planner and refused if it stays that way, unless `allow_unchecked_results` is on.

Workers do not receive remote-provider credentials. They cannot change controller files, controller data, another worktree, an integration worktree, or protected branches. Partial work and denied-operation evidence are preserved.

### Worker network isolation

`omp_execution.network` in `config/controller.json` is `isolated` (the default)
or `host`. With `isolated`, each ACP worker runs in its own empty network
namespace (`bwrap --unshare-net`). The worker cannot reach the controller's
loopback API, the dashboard, the control plane, or anything else on the host
network. Its only way out is a controller-owned relay to the one configured
inference endpoint, which must be a literal loopback HTTP address such as
`http://127.0.0.1:8000`. The relay copies bytes to that one upstream and offers
no other destination. If the sandbox cannot create a network namespace or the
relay is unavailable, the worker does not start; it never falls back to the host
network.

`host` lets workers share the host network, including the controller's own API.
Use it only when you accept that, and expect `forgecommand doctor` to report
`sandbox.worker_network` as DEGRADED. In normal operation doctor proves the
boundary with a real, bounded probe in a throwaway sandbox that uses the
production settings.

### Controller checks

Required checks run candidate code, so they run only inside a bubblewrap
sandbox with no network, wrapped in `prlimit` resource limits: 8 GiB of data
memory, 1 GiB maximum file size, no core dumps, and 4096 open files. A check that
exceeds its time limit is recorded as a timeout, not as a controller fault.
If bubblewrap or `prlimit` is missing, or the host blocks unprivileged user
namespaces, checks are not run and verification fails closed (unless one of the
container or cluster routes below is configured, which gives checks isolation of
their own).

A task that changes files must declare at least one required check, because an
empty list would pass without verifying anything. Setting
`allow_unchecked_results` to `true` in `controller.json` accepts such results
on a deployment that has chosen that; it defaults to `false`.

The sandbox is a defense boundary for the qualified command set, not permission to run arbitrary untrusted software on the host. Keep the operating system, OMP, model harnesses, and isolation tools patched.

#### Check sandbox in containers and clusters

A default container or pod cannot build the bubblewrap sandbox, so checks fail closed there. Two opt-in routes give checks isolation without ever running them unisolated. `forgecommand doctor` (`sandbox.controller_checks`) names the path in use: `in-process-sandbox`, `job-fallback`, or `unavailable`.

- **Shipped profiles** (`deploy/security/`). A seccomp profile that is Docker's default allow-list plus exactly `clone`, `unshare`, `mount`, `umount2` and `pivot_root`, and an AppArmor profile that is Docker's default with `userns`, `mount` and `pivot_root` allowed. Compose adds them with `deploy/compose/compose.check-sandbox.yaml`; Helm with `security.checkSandbox.profile`. A profile applies to the whole container, not to the check runner alone, so any process in it may create user namespaces and mount inside them. Capabilities stay dropped, the root stays read-only, and `no-new-privileges` stays on, but the kernel's attack surface for that container grows; keep the host kernel patched and use the profiles only on containers that run checks. Unmasking `/proc` (Docker `systempaths=unconfined`, Kubernetes `procMount: Unmasked` with a pod user namespace) is part of this trade-off because bubblewrap mounts a private `/proc`.
- **Kubernetes Job fallback** (`verification.jobFallback.enabled`, off by default). Each check runs in its own Job. Authority and blast radius:
  - The controller's ServiceAccount is bound to a namespaced Role: `create`, `get`, `list`, `watch`, `delete` on `jobs`, `get` and `list` on `pods` (a log can only be read by pod name, so the controller must find the Job's one pod), and `get` on `pods/log`. No ClusterRole, no Secrets, no writes to Pods. The default chart has no Role, no RoleBinding and no service-account token; with the fallback the token is projected into the controller container only, expires in an hour, and never reaches the check pods.
  - The check pod is untrusted: no token, non-root, read-only root, no capabilities, `RuntimeDefault` seccomp, CPU and memory limits, a deadline, and a NetworkPolicy that denies all traffic. The pod itself tests that default-reachable addresses (the API server, cluster DNS) are cut off and refuses to run the check otherwise, so a cluster that does not enforce NetworkPolicy fails closed.
  - The candidate reaches the pod as a read-only copy that the controller made on its own state volume and hashed. The pod verifies the hash first. The verdict is the exit status Kubernetes records for the container; the log record (output and digests) is cross-checked against the controller's own values. A digest mismatch, a missing or extra record, a missing permission, or any unknown Job or pod state fails the check. Nothing the pod prints can turn a failure into a pass.
  - The copy has no Git metadata, so a check that runs Git commands fails in a Job rather than reading the controller's repository.

## Write scope patterns

Read and write scopes are path patterns matched segment by segment:

- `*` matches within one path segment and never crosses `/`;
- `**` as a whole segment matches any number of segments (`src/**` is the
  whole tree under `src`, and a trailing `**` needs at least one segment);
- `?` matches one character other than `/`, and `[...]` classes stay within a
  segment.

Paths and patterns containing `..`, an absolute path, a backslash, a NUL, or
an empty segment never match, and tasks with such scopes are refused when
they are added. Before this rule, `*` also crossed `/`, so `src/*` reached the
whole tree; it now reaches only direct children. `doctor` (`scope.semantics`)
lists unfinished tasks whose scopes now reach fewer tracked files. The
scheduler treats two scopes as overlapping unless they are provably disjoint,
and counts tasks waiting for a machine to reconnect as active.

## Network and dashboard

Model endpoints must be loopback HTTP addresses, and the controller's default dashboard and `/api/v1` API bind to loopback. A repository may declare a private-network requirement, but that requirement applies only to that repository.

The default dashboard and `/api/v1` API (`serve` with no listener options) are read-only, bounded, and loopback-only, and they answer only to their exact `host:port`. They serve the Status page at `/` and `/dashboard` and add no route to project, message or decision data; `/work` and the links to one project or message show a static statement that projects need a sign-in. Once accounts exist, the administrator feeds (tasks, objectives, attempts, events, audit events, jobs, blockers, environments, publications, dependencies, retry decisions) need a sign-in too and this listener refuses them. The page has no sign-in form, because this listener cannot sign anyone in. They omit credentials, environment values, authorization material, and full worker output. Never expose port 8765 directly.

Remote viewing and remote decisions use a separate, opt-in, token-authenticated listener (`serve --api-listen`). It accepts only loopback, private, link-local, or shared-address (VPN) addresses, never a public one, and it refuses to bind every interface unless you explicitly opt in for an already-isolated network. It checks the Host and Origin headers, gives each listener its own request limits and deadlines, and rate-limits refusal and failed-login audit records. It speaks plain HTTP, so use it only on a trusted private network or behind a TLS-terminating proxy. Human-only decisions over any interface need a human principal and a precondition digest. See [Administer from the command line](../guides/administer-from-the-cli.md).

### Authenticated listener: two independent checks

The authenticated listener requires two independent checks before any request succeeds:

- **Network peer check.** The listener is bound to a loopback address on the controller host. A proxy on the private network (nginx, HAProxy, or equivalent) sits in front and authenticates the peer by its network address (verified by the gateway, not by ForgeCommand). Only peers in the proxy's allow list can reach the listener.

- **Bearer token check.** Every request, including reads, must carry a bearer token in the `Authorization: Bearer TOKEN` header. The token is a short secret generated once and shown to the operator; only its SHA-256 hash is stored in the database and never logged. Tokens carry one or more scopes. Data routes and health checks require the `read` scope. Tokens expire and can be revoked by their ID; revocation takes effect on the next request. A malformed token, an unknown token ID, an expired token, a revoked token, or the wrong scope is refused identically to avoid revealing which tokens exist.

### Dashboard actions (D-022)

An operator decision (2026-10-07) lets a device act, not only read, through the gateway: the same
per-device tokens can carry action scopes (`task:review`, `task:cancel`, `control:switch`,
`work:submit`; the `dashboard-actions` preset grants them). The cost is accepted:
**a stolen action token can act as well as read** until it is revoked or expires. These measures stay
mandatory and are tested:

- Actions are intents, so the controller re-verifies each one. Human-only decisions (approving,
  clearing the emergency stop, describing work, confirming and discarding a plan) refuse automation
  principals even with the scope, and are bound to a precondition digest of the state the person saw.
- The gateway forwards writes only to the exact intents endpoint; nothing else is writable. The
  controller still answers only on loopback and checks the Host and Origin of every request.
- A token travels only in the `Authorization` header and is never in a cookie or a URL, with one exception: the one-time sign-in link from the Admin page's QR code carries a device token in the address fragment (`#token=`). The fragment is not sent to the server, and the page moves the token out of the address and the history at once. It is kept in
  session storage (this browser tab only) by default, and in local storage (this browser, for as long
  as that sign-in lasts) only when the person chooses **Remember this device**. Pages carry a strict
  content security policy: scripts and styles only from the controller itself, no inline script or style, no framing,
  no forms, no third-party code.
- Stage 17c (D-036): **documents are untrusted data.** A person can attach files to a request; the controller judges what each one is from its content, scans text for secrets
  (a file with findings is attached only when the person says "send anyway"), stores it in a private directory named by its SHA-256 digest (directory 0700, files 0600, read back
  only after the digest and size match), and hands it out only to people who may read the request. Documents are never executed, never opened as anything but bytes, never
  committed and never instructions to the controller. A planner and a reviewer are given them as data labeled as untrusted; a worker gets them as read-only files in a
  directory of its working copy that version control ignores, and verification refuses a task whose reference files were added to, removed or changed and a candidate that touches
  that directory. **Data boundary:** a document, a request text and a direction reach a cloud route only when the cloud decision for the request's project allows it, read from
  durable state at the moment of the call (and again right before it), and what may go is redacted like any other text sent there (this includes the plan feedback made from a person's
  directions and clarification answers); otherwise they stay local. The planner's decision about a direction is asked of the **planner route** across that same boundary (fresh decision,
  redacted when a cloud route could carry it, local planner only when cloud is not allowed, the local answer-role endpoint as the last resort, a 120-second limit). A picture is passed to a route
  as a file, never as encoded text in the request. The text of a PDF is read by `pdftotext` in the sandbox (20 seconds, no network, 2 MB of output) and treated like any other text. A worker's reference
  files are exactly the files its task packet names: they are written through directory descriptors that refuse links, a repository that already has a `.forgecommand` stops the dispatch, and verification
  reads the directory strictly (links, pipes and devices are refused unread). A candidate may not add a link that points into `.forgecommand/`. **Shared ignore rule:** the ignore entry goes in the
  repository's shared `info/exclude`, which git shares between all working copies of the same repository, so `.forgecommand/` is ignored by every working copy of that repository, not only the task's;
  nothing is committed through it and verification checks the directory file by file. Uploads take their own four slots (two per person), the disk must have 1 GiB and 5% free, and one person
  keeps at most 500 MB. No audit row holds a document's content or a direction's text. A document is deleted 24 hours after its upload if it
  was never attached; an attached one goes only with its request.
- FC-32.3: **attachments on messages.** A project's messages (a queued instruction, a direction, a request's text) can carry files; they are the same untrusted documents, with the same limits, scan and
  storage, and every rule above holds. What is new:
  - **A packaged file is never opened in the controller process.** The text of a `.docx` is read like a PDF's, by a standard-library program started as `python3 -I -S` inside the same sandbox (no network, read-only
    system, own empty temporary folder, no capabilities, CPU, memory, file-size and 20-second limits; only an exit code and at most 2 MB of bytes come back, and the program's words are never shown, only a code
    that the controller maps to its own sentence). The program refuses more than 2,000 parts, parts that claim more than 100 MB together, a part packed more than 150 times (once over 1 MB), a name that is empty,
    absolute, has a drive letter, a backslash, a NUL or a `..` part or appears twice, an encrypted part, macros, a text part over 32 MB, not UTF-8, nested over 200 levels or containing `<!DOCTYPE`, `<!ENTITY`,
    `<!ELEMENT` or `<!ATTLIST`; it reads only `word/document.xml`. A hostile file is refused at upload and nothing is stored. A ZIP that is not named or declared as a `.docx`, and macro-enabled types, are refused.
  - **Nothing is sent to a cloud route without the request's own consent, and never under the lock.** When the attachments need reading beyond local text parsing (pictures, or documents whose text could not be read), cloud
    use is not already allowed for the request and no usable, qualified local route reads pictures (FC-32.4: a local model whose endpoint sets `accepts_images` and whose picture check passed, on the planner list and qualified; an allowlisted kind marked `local: true` counts only as such a route; never inferred from `offline_capable`), the
    request **waits before planning** and a `cloud_analysis` decision asks the person once. Allow runs `request.allow_cloud` (the existing per-request consent, with its authority check, re-judged when it is answered:
    the air-gapped lock or cloud connections turned off since refuse it); Continue plans with the parsed text only. Under the lock, with connections off or no cloud route, only Continue is offered. Pictures go to an
    image-reading route only when cloud use is allowed for the request, as before. An automation job's request never waits and never gets a cloud consent from this.
  - **A local model that reads pictures (FC-32.4)** is an operator's explicit option, off by default (`accepts_images` and `max_pictures` on an endpoint, which must be on this machine or a declared private network). An administrator turns it on or off with `forgecommand setup endpoint pictures` (a plan, then a confirm) or from the Fleet card of the Admin page, where only a person signed in with an administrator account and a live admin session can; the command and the page turn it on only for a server on this machine. Pictures are sent to it only after the Fleet's synthetic picture case (role `vision`, judged by the controller) passed for it; each is checked against its digest and the 4 MB cap, sent as base64 image data to that endpoint only, at most `max_pictures`, and never written to a log, trace, activity entry or audit detail. No cloud consent is needed for such a route, and it works under the air-gapped lock.
  - **Downloads are never pages.** `Content-Disposition: attachment`, `application/octet-stream`, `nosniff`, `Content-Security-Policy: sandbox`, `no-store`. A project's members (viewer and up), an administrator and the workstation may
    download a file attached to a message of the project, and a reader of the request as before; anyone else, a blocked account and a removed or purged file get the same "not known".
  - **Files held by a queued instruction** are kept from the 24-hour sweep while it waits (record `project_instruction_documents`, append-only) and released to it when the instruction is withdrawn; a project purge removes them.
- A token request body is at most 16 KiB (exactly two intents, a request and a direction, may be up to 512 KiB, and a document upload up to 10 MB at its own route), each principal may send 30 requests a minute, every request
  has an idempotency key and an expiry, and every accepted, refused and completed intent is audited
  with the principal (one per device) and the source address.
- Tokens expire after 30 days, warn seven days ahead, and can be revoked one device at a time.
- No action can push, publish, merge or deploy; SHADOW boundaries are unchanged. Describing work
  records nothing in the database until the same person confirms the stored, digest-checked plan.
- Requalifying the Fleet (D-029, scope `fleet:requalify`, human principals only) never stops running work, never
  changes the active Fleet except through the activation a person confirms against the digest of the results they saw,
  and cannot give the confirmations that stay at the workstation (a deployment profile change, a plain-HTTP data boundary).
  A scope is added to an existing token only at the workstation (`forgecommand token grant`, audited, append-only).

### Requests, answers and new projects (D-023)

The dashboard turns each sentence a person types into a request. The additions are bounded the same way:

- **Model words are evidence, never authority.** A model's decision to treat a message as a question or as work
  only chooses what the page offers first, and the person can switch it before anything runs. A model's answer is
  shown as the model's words and kept with the request. Neither one creates a task, edits a file, or starts work;
  only the person's confirmation of a stored, digest-checked plan does.
- **The `answer` role has no tools.** It is qualified like every other role. The call carries two chat messages
  and no tool definitions, goes only to the configured model endpoint, is bounded in size and time, and a reply
  that asks for a tool is refused. Without a current qualification for the role nothing is asked of a model.
- **New projects stay inside one folder and have no remote.** A plan can name a new project, but the folder
  (a direct child of the configured `workspace_root`, with a restricted name) is created only when the plan is
  confirmed. An existing folder, a bad name, or a path that would leave the root is refused; if a step fails
  only the folder just created is removed. ForgeCommand starts a local repository there and never adds a remote.
- **Canceling stops the call.** Canceling or switching a request closes the model connection in flight, or runs
  the planner's own cancellation, discards the unconfirmed plan and ignores a late result. After confirmation only
  the existing task cancellation applies.
- **Request files are private.** Requests are kept as 0600 files in a 0700 folder under the controller's runtime
  directory, and the state of confirmed work is read from the controller's records each time, so a request file
  cannot claim more than the controller recorded.

### Accounts, sharing and what a reader may see (D-028, D-033, Stage 17a.1)

Once the first account exists, work belongs to a person, not a device, and the server enforces who may read and do what.
The dashboard hiding a button is a courtesy; it is never the control.

- **One rule, in one place.** `request_authority` decides ownership and level for requests, plans, tasks, reviews and
  approvals: the workstation's operating-system identity is an admin; an admin account does everything; an operator
  account controls what it asked for from any of its devices and the projects it owns, and has exactly the level it was
  granted elsewhere (read < edit < review < approve); a device with no account and any non-human principal act on
  nothing but what they asked themselves. Before the first account exists D-032's rule holds unchanged. Unknown accounts,
  grants, projects and unreadable records fail closed.
- **Scope and level are separate checks.** The scope says what a device may do at all; the level says what this person
  may do on this project. Both run in the intent pipeline, and the plan, request and task code checks the level again.
  Human-only decisions, precondition digests and SHADOW mode are unchanged; no level gives publication or integration
  authority. Approving changed work needs the approve level on the project.
- **Hidden work looks absent.** A reader who may not read a request, plan or task gets the same answer as for one that
  does not exist, from every read, precondition and action route; a precondition never describes work the reader cannot
  read, and "Clear all finished" names only requests the caller may edit.
- **Status and the timeline leak nothing.** Everyone sees health, the Fleet and capacity. Work the reader may not read
  is described only as "a task in a project not shared with you", with no name, text, identifier, command or result; the
  raw feeds that list everyone's work by name are for administrators. A leak test fails if any of that appears.
- **Accounts and tokens.** A disabled account's devices are refused in plain words (not counted as a failed sign-in).
  Account, device and grant records hold no token or secret; account records are never deleted; every change is audited
  with the operating-system identity of the person at the workstation. Changing who owns what is a workstation action.
- **Sign-in activity is for administrators.** A visit is recorded once (account, device, address, method), failures keep
  their address, and both are visible to administrators only. Five failures from one address within ten minutes warn on
  Status and make that address wait 10, 30, 60, 120 and at most 300 seconds, bounded and never permanent; an address on the
  controller's own machine is never made to wait, and a forwarded address is trusted only from a proxy on that machine.

### The admin page, admin sessions and the emergency administrator (D-028 addendum, Stage 17a.2)

The admin page adds powers (create and remove people, issue and revoke device tokens, restrict devices, share projects),
so each is gated twice and none is a new kind of authority.

- **The server is the control.** An admin change needs an admin account's full device, a live admin session bound to that
  exact token, a human principal, the change's own precondition digest and the usual scope and rate checks. The page hiding a
  button, or showing the tab, decides nothing. Unknown sessions, accounts and unreadable state fail closed.
- **Sessions are short, bound and in memory.** A session is held only in the controller's memory (a restart ends it), ends after
  15 minutes without an admin request and the moment its token is revoked or restricted or its account is disabled, demoted or
  removed (re-checked on every admin request, so a change made from the command line ends it too). Starting, ending and expiry
  are audited with the reason. Another token of the same person is not covered.
- **Nothing here is publication, integration or approval authority.** No role or session adds a scope to a token, approves
  changed work or publishes; human-only decisions stay human-only and SHADOW mode is unchanged. A signed-in session holds
  `publication:approve` so a person can record (attest) and verify a publication they pushed by hand and, with a fresh step-up, approve one locally.
  Local publication approval (`publication.approve_local`) is done by the workstation, by a token the workstation granted `publication:approve`, or by a signed-in person with the
  project approve right (including the person who asked for the work) who confirms with their own password or authenticator code at that moment: a single-use proof bound to the
  session, the account and the exact plan digest, spent only when the approval is carried out. A session without the proof, a restricted session and the emergency administrator are refused and audited. A token issued or re-issued on the page is a
  person's token on an active account, never automation, and its scopes are exactly the existing `dashboard-read` or `dashboard-actions`
  preset: a token holding any other permission (`publication:approve`, `admin:tokens`, `machine:abandon`, ...) or belonging to automation is re-issued
  only at the workstation, so the page cannot hand out a secret with more authority than the presets. The names `local:...` and `emergency...` are reserved.
  A QR sign-in link may name only an address the listener was started for.
- **Lockout protection.** The last active administrator cannot be demoted, disabled, removed or blocked, and its last full
  device cannot be revoked, restricted or detached, from the page. A restriction on a device is a row for the device, so lifting
  it gives its tokens back exactly the scopes they were issued with; a token issued read-only stays read-only.
- **Secrets are shown once and recorded nowhere.** A new token or passphrase appears only in the single response (or terminal
  output) of the call that made it. Audit rows, the intent record and its replay, logs, the CLI log and every list hold only
  identifiers, scopes and times; an idempotent replay says the secret was shown once. Tokens remain SHA-256 hashes. A
  sign-in link's `#token=` fragment is never sent to the server; the page stores it like a pasted token and removes it from the
  address and history at once.
- **The emergency administrator.** Its passphrase is generated (160 bits), shown once and kept only as a salted scrypt hash and
  its parameters. It can be used only from a browser on the workstation at the loopback address: the loopback listener, which
  is otherwise read-only, gains exactly two write paths (sign-in, and admin changes under the session it returns) and refuses
  anything with `X-Forwarded-For`, `Forwarded`, `X-Real-IP` or `X-Forwarded-*`, a peer that is not this machine, a `Host` that is
  not the loopback address and a cross-origin request. Its session secret is random, held only in page memory, sent in a header
  (never a cookie) and lasts 15 idle minutes and 60 minutes at most; it also ends at once, in whichever process, when the passphrase
  it was opened with is replaced. A wrong passphrase gets the same words every time and the progressive wait of
  F-058. A use **spends** the passphrase until a new one is set at the workstation, is audited (`EMERGENCY_ADMIN_USED`) and
  shows as a red notice on Status, to everyone, until an administrator acknowledges it. It can do admin changes only: every
  other intent is refused (it cannot share projects, and it cannot acknowledge its own use: an administrator's own account or the
  workstation does that), as is anything else on the loopback listener. Passphrase checks are serialized behind the wait, so a burst of
  simultaneous guesses cannot all pass it; the wait is one bucket for the workstation, and the workstation command line is always the recovery.
  If a use was not yours, replace the passphrase (that ends the session) and restart the controller if in doubt.

### Password sign-in: credential storage, the key file and throttling (D-035, Stage 17a.4)

A password is a second way to prove who a person is, never a new authority: the session it opens is a device of the account, and
every rule above (levels, read-only, Block, admin sessions, human-only intents, SHADOW mode) applies to it unchanged. Device tokens and
the emergency administrator work as before.

- **Passwords.** 12 to 256 characters, not the account name, not on a bundled list of common passwords (and not a trivial shape such as
  a repeated word or a run of digits). Stored only as `hashlib.scrypt` (n = 2^15, r = 8, p = 1, 32 bytes, a random 16-byte salt per
  password) with the parameters of that row, so the cost can grow later; compared with `hmac.compare_digest`. A stored row asking for more
  memory than a fixed limit is treated as unreadable. Unknown account, wrong password and a missing password all run exactly one scrypt of
  the standard cost and give the same words, so the answer and its timing do not show which accounts exist. At most four password checks run at
  once, which bounds how fast anyone can guess.
- **Setup codes** are 100 random bits, stored only as a SHA-256 digest, single use, 24 hours, one pending per account (a new one replaces it),
  and shown once. A reset deletes the password row, so the old password stops at once.
- **Session credentials** (`fcs1.<id>.<secret>`) are 256-bit secrets stored only as a SHA-256 digest, sent only in the `Authorization`
  header (no cookie, no address), compared in constant time, and refused at the next request when the account is disabled, removed, or the
  sign-in ended, ran out its 12 hours or 2 idle hours (30 days when remembered). A session that does not exist and a wrong secret are the same
  refusal. The session identity (`session:<id>`) is in the reserved device-name space and can never be given a token.
- **Authenticator codes** (TOTP, RFC 6238: HMAC-SHA1, 6 digits, 30 seconds, one step either side). The newest accepted time step is
  recorded per account (atomically), so a code cannot be used twice. The seed is encrypted at rest with a **controller key**: 32 random bytes
  in `credential-key` in the controller's state directory (mode 0600, owner only, created on first need with `O_EXCL`; a symlink, a wrong
  owner or wrong permissions are refused). Two subkeys are derived with HMAC-SHA256 of the labels `forgecommand-totp-enc` and
  `forgecommand-totp-mac`; the seed is XORed with the keystream `HMAC-SHA256(enc_key, nonce || counter_be32)` under a fresh random 16-byte
  nonce, and the stored tag is `HMAC-SHA256(mac_key, b"v2" || account_id || 0x00 || nonce || ciphertext)` (the version stored with it is 2), so a sealed
  seed cannot be moved to another account. The tag is verified in constant time **before** anything is decrypted. A new key is never created while other
  authenticators exist: a lost key file must not silently orphan them (the person is told to restore the file, or an administrator clears them).
  The file is checked on the opened descriptor (regular file, owner, mode), not on its name, and a pipe or directory in its place is refused.
  A person on the network is told only "Authenticator codes are unavailable on this controller right now; ask an administrator."; the path and the commands stay in the log and at the workstation.
  The standard library only: no third-party crypto. A missing, replaced, unreadable or unsafe key file, or a record that fails its tag,
  fails closed with a plain message (the sign-in is refused and an administrator can clear the person's authenticator); a password-only
  account is unaffected. The key file is in the state directory beside the database and outside every backup: without it a restored database
  keeps passwords but its authenticators cannot be checked until an administrator clears them.
- **Guessing resistance.** A password wait is **enforced before anything is checked**. Failures are counted per
  address, per account name from each address, and per account name across all addresses in a rolling two minutes. A single wrong password
  never locks the owner out, and changing addresses buys no extra guesses: at most three bad attempts for an account every two minutes. Every
  address, the ones that failed included, waits for the account while three or more attempts for the name failed within two minutes, and only
  as long as that holds; an address that failed for an account also keeps its own growing wait for it, and the longer wait applies (audited
  `SIGN_IN_REPEATED_FAILURES` when it starts). Failures are counted per address and per account name (an unknown name exactly the same, so the two cannot be told apart; the authenticator code is part of what is
  counted, so every wrong code is a failure). The fifth failure in ten minutes starts a wait of 10 seconds; each failure made after a wait ended
  makes the next one 30, 60, 120 and at most 300 seconds. While an address or an account waits, **every** attempt for it, the right password
  included, is refused with `429` and the real `Retry-After`, without running scrypt, without saying anything about the account (no "authenticator
  needed", no "disabled") and **without being counted**, so a wait never grows into a permanent lock. The trackers are sticky: ten quiet minutes
  forget the count but lower the wait level by one step only, and while the level is above zero the next failure waits at once, so pausing buys
  no fresh attempts. The bound is therefore about one guess per five minutes per account in the steady state (and per address), on top of the
  length rule, the common-password check, the scrypt cost and at most four checks at once. Only one password check per account (case folded)
  runs at a time; a parallel attempt for the same account is refused at once without being checked. The setup-code path honors the address's
  wait but not the account's, so a person can always recover with a code; changing a password or the authenticator from a signed-in account
  honors the account's wait and counts a wrong password or code like a wrong sign-in. The failure trackers are a **fixed array of 4096 buckets**
  indexed by a keyed hash (a random key per process) of the address or name: memory is fixed, a flood of other names or addresses cannot push a
  streak out or stop the counting, and a collision only makes a wait stricter. Someone who can guess an account name can hold that account
  only by sending three failures every two minutes, and every address then waits for it, the sending ones too (never for good;
  device tokens, sessions and the emergency administrator are unaffected); an address on the controller's own machine that forwards nothing is exempt from the address wait, as for tokens.
  Device tokens and session credentials keep the F-058 rule: a correct one is never held up by a wait. An administrator sees "repeated failures"
  rows in Sign-in activity and a warning on Status (naming an account only when it exists).
- **Restricting a password sign-in** (making that device read-only) limits only that one sign-in: the person can sign in again and get a full one.
  To limit a person, change their role or disable the account (which ends their sign-ins). A read-only sign-in or token can still change its own
  password, authenticator and sessions (they act only on the signed-in person's own credentials, never on work) and nothing else.
- **No secret is recorded.** Passwords, setup codes, session credentials and authenticator seeds never appear in an audit row, the intent
  record or its replay, a log (including the CLI JSON log, whose redaction knows these key names and the `fcs1.` and `otpauth://` forms),
  evidence, an export or a response, other than the single response that issues them. The parameters of the account intents that are passwords
  or codes are left out of the request digest that is stored. Failed sign-ins are audited without the submitted name unless it is an existing
  account.

### Sign-in with an identity provider: the flow, what is validated and why, and the secret source (D-028, D-035, Stage 17a.5)

Optional, off by default, and never a new authority: the session it opens is a device of the account, and every rule above (levels,
read-only, Block, admin sessions, human-only intents, SHADOW mode) applies unchanged. Device tokens, password sign-in and the emergency
administrator work whether it is on or off. Setting it up as a provider shared with other local products, on a private network or offline, is in the [identity provider guide](../guides/identity-provider.md).

- **The flow** is the authorization code flow with **PKCE (always S256)** and a **nonce**, as a confidential client. The state is 256
  random bits; the controller keeps its SHA-256 digest, the verifier and the nonce on the server only, bound to the requesting address, to the
  provider settings in force and to a random **binding** value the sign-in page keeps in its own browser tab (only the binding's digest is kept, and it travels
  in a request header, not an address), single use and valid for 10 minutes. A state is consumed even when the sign-in is refused. The binding stops a login CSRF: a
  sign-in an attacker started in another browser cannot be finished in the victim's tab. A browser never sends an ID token: the controller exchanges the code itself.
  The provider's `iss` on the way back (RFC 9207), when sent, must equal the configured issuer.
- **Why the ID token's signature is not checked.** OpenID Connect Core 3.1.3.7 allows a client that receives the ID token **directly
  from the token endpoint over TLS** to rely on that channel for the issuer's authenticity instead of verifying the signature. The
  controller is a confidential client (it authenticates with the client secret), the connection verifies the server's certificate and host
  name (the system's certificates, or only the configured private CA file), and the token comes only from the endpoint the controller
  called. What the controller does validate: `iss` equals the configured issuer exactly; `aud` contains the client id (and `azp` equals it
  when there are several audiences, or when present); `exp` has not passed and `iat` is not in the future nor older than ten minutes, each
  with a two-minute clock skew; `nonce` equals the one it kept; `sub` is a plain string of at most 255 characters; and the groups claim is
  a list of strings (from the ID token, or, when the token has none, from the userinfo endpoint, whose `sub` must be the same). Anything
  missing, of the wrong type or unknown fails closed. The discovery document is fetched from the configured issuer over TLS and its
  `issuer` must equal the configured one; it must offer the code flow, PKCE S256 and a client-secret method at the token endpoint.
- **Where the controller may connect, and for how long.** Only to the issuer's host, or to hosts the setting lists explicitly: discovery, token endpoint
  and userinfo endpoint must be on those hosts (the authorization address too, which only the person's browser opens). HTTPS only: plain HTTP to a
  loopback address exists for the test harness behind an environment variable (`FORGECOMMAND_OIDC_TEST_ALLOW_LOOPBACK_HTTP`) that no setting and no service
  file sets, and is refused otherwise. No proxy, certificates verified and the host name checked, a 1 MiB response limit, a redirect only for a GET to an allowed
  host (a redirected POST or a redirect elsewhere is an error). **One wall-clock limit of 10 seconds covers the whole request**, from the name lookup (done with
  its own 4-second limit in a helper thread) to the last byte: every connection is registered with a watchdog that shuts it at the deadline, so a provider that drips
  its headers or body, or never finishes a handshake, cannot hold a caller longer (a per-read timeout does not bound a slow trickle). The administrator's network
  test and the discovery fetched when a person signs in use the same limit; the administrator's test runs **before** the execution lock (shared with scheduling) is taken,
  and only the save, with its settings-version check, runs inside it. No new third-party dependency: `urllib.request` with an `ssl` context.
- **The certificate authority is read once, and the address is pinned (D-074, FC-26).** (1) A configured private CA file is checked and read **once**, from the one open file (a regular file, not a link, at most 1 MiB,
  owned by root or the controller's user, not writable by others, in the private directory or under a system certificate path, holding at least one PEM certificate), and the TLS context is built from
  that text; the file is not read again by path, so swapping it between the check and the use changes nothing. With a CA file, **that authority alone is trusted**: the system's authorities are not added.
  (2) The provider's host is **looked up once per request**, every address in the answer is checked, and the connection is made to exactly those addresses (the host name still decides the certificate and
  the SNI), so a name server that answers differently the second time cannot redirect the connection. **Link-local (`169.254.0.0/16`, `fe80::/10`), unspecified, multicast, broadcast and reserved
  addresses are refused** before anything is sent (as for tool servers, D-057; an IPv6 address that carries or translates to an IPv4 address is refused when that IPv4 address is: IPv4-mapped and SIIT `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, IPv4-compatible `::/96` except `::` and `::1`, 6to4 `2002::/16`, and Teredo `2001::/32`, where both the server and the client address are judged); loopback and private ranges stay allowed, because a provider on the local
  network is the normal case; if any address a name leads to is refused, the request is refused. The issuer stays outside the cloud-access rules (D-028) and the time limits are unchanged. (3) An **IPv6 literal**
  may be the issuer's host or an extra host, written in brackets (`https://[fd00::10]:8443`, `[fd00::10]:8443`), stored in one canonical spelling. What is deliberately **not** done is recorded as backlog:
  ID-token signature verification through the provider's keys (it needs a cryptography dependency, which is the operator's decision, and the direct-TLS rule above stands), provider sign-out,
  back-channel logout, and a configurable clock skew and audience. `forgecommand doctor` has a read-only `sign_in.oidc` check (issuer host, whether the CA file passes, last provider sign-in; no secret, no
  path or query, no request to the provider).
- **The client secret, where it comes from and where it can go.** The setting names the source and never holds the secret. `file:<path>` must be a regular file (not a symbolic
  link) **directly inside `<controller state directory>/oidc/`** (a real directory, owned by the controller's user, mode 700), owned by the controller's user, mode 600; any
  other path (an SSH key, the `credential-key`, a file elsewhere in the state directory) is refused. `systemd:<name>` reads `$CREDENTIALS_DIRECTORY/<name>` (not readable by
  others) and the name must start with `forgecommand-oidc`, so a setting cannot name another credential of the service. It is read fresh at each use, sent only to the
  provider's token endpoint (HTTP Basic, or in the body when only that is offered), and appears in no log, audit row, setting, history, export,
  response or error message; a refusal names the source and what is wrong with it, only to administrators and the log. A private CA file is held to the same discipline
  (a regular file, not a symbolic link, not writable by group or others, owned by root or the controller's user, inside the same directory or under a system certificate path).
- **Where the secret can be sent is chosen at the workstation only.** The provider's address, the client id, the secret source and the CA file can be set or changed only by
  the workstation command line (the local identity). The admin page and the admin intents may change only the button label, the scopes, the groups claim, the group
  names and the extra hosts, laid over the stored setting, and only after the setting was first made at the workstation; a request from an admin device that names the other four
  fields is refused (preview and submit), and nothing is sent anywhere. So an administrator's browser (or a stolen admin session) cannot make the controller post a file or
  its client secret to an address of the attacker's choice. The workstation command line asks the running controller to run its test over the control socket (the operating-system
  user only), so a systemd credential is read with the service's own credentials.
- **Mapping and accounts.** Group names match exactly (case-sensitive, never by prefix or substring); an administrator group wins over an
  operator group; a person in neither is refused. The role is read from the groups at every sign-in; a person who is no longer in a mapped
  group is refused and their sessions end (**a removal takes effect at the next provider sign-in, within 12 hours at most; Block cuts a person off at once**). A provider sign-in is never
  remembered. The subject (`iss` + `sub`) is linked to one account, created at the first sign-in; it is never
  joined to an existing account by name, and no provider sign-in creates the first account of an installation (that turns person-based
  access on and is an administrator's decision). A provider account has no password row, no setup code and no authenticator, and its role
  cannot be set locally. The emergency administrator and device tokens are unaffected; turning the provider off, or removing its administrator groups, warns in the preview when no
  administrator could sign in without it.
- **Guessing, flooding and logs.** Starting a sign-in is limited per address and in total (the table of addresses is bounded by dropping the longest-quiet one, never by clearing it).
  A garbled or forged callback counts with the address's password failures; a problem on the provider's side counts on a separate tracker that never delays a password sign-in; a refusal that
  needed a successful provider sign-in, and a provider outage, are not guesses and are not counted. **No log line ever carries a query string**: the request logger removes everything from
  the first `?` of any logged text, because the provider's way back to `/sign-in` carries a one-time code and a state. (A reverse proxy in front must do the same: log the path, not the
  request line or `$request_uri`.)
- **No secret is recorded.** No client secret, authorization code, access or ID token, state, verifier or nonce appears in an audit row, the intent
  record, a setting, its history or export, a log or a response (the one exception is the authorization address returned to the person's own
  browser, which carries that person's state and nonce). The audit trail records that a provider was configured and its digest, each sign-in with the
  method `oidc`, and each refusal with a short reason.

### Cloud connections, the air-gapped lock and repository cloud access (D-027, Stage 17a.3)

A cloud connection (an agent command-line tool signed in with the operator's own account, or a hosted API) sends a repository's
context outside the machine, so it is a data boundary and is closed by default.

- **The server is the control.** At every planner and reviewer call the controller reads the stored settings and the repository's
  grant at that moment and allows the cloud route only when cloud connections are `on`, the air-gapped lock is off **and** the
  repository is granted. The Admin page, a hidden button or a stale answer decides nothing. Unknown or unreadable state is no cloud:
  a settings record that cannot be read, fails its digest or holds an unknown key or value, a grant ledger that cannot be read, a
  repository the controller does not know, and a database whose ledger lost a guard all mean the call stays local.
- **Closed by default, never inferred.** Connections are off on a fresh install and on an upgrade. Nothing is derived from the
  configuration file, the configured adapters or earlier use. Turning connections on grants nothing; every repository is
  local-only until granted, and a grant is revocable, listed and audited (`CLOUD_ACCESS_GRANTED`, `CLOUD_ACCESS_REVOKED`).
- **The lock wins, and has a narrower door out.** The air-gapped lock forces connections off and forbids turning them on. An
  administrator may set it, but it is removed only at the workstation command line (the operating-system identity) or by the
  emergency administrator: an admin device is refused in the preview and when sent, and the refusal names the command.
- **A refusal is the local `local_only` behavior, not a new path.** The call uses the local route, HIGH and CRITICAL work goes to a
  person, and a reviewer never reviews its own work. A local adapter profile (bound to a local endpoint, no credential) is not a
  cloud route; an agent command-line tool, a stored key or a non-local network policy is. The decision is recorded in plain words
  with the plan or review. A request already in flight when cloud is turned off does not start a new cloud call afterward.
- **Versioned and optimistic.** Settings changes are immutable versions with history; a change names the version it was based on
  and is refused when that is no longer the newest. No setting, version, history row, audit row or export holds a key, token or
  passphrase. Secrets in prompts are still redacted before anything is sent; this boundary decides whether anything is sent at all.
- **No new authority.** None of this grants integration, publication or approval authority; human-only decisions and SHADOW mode
  are unchanged. An operator may grant or revoke only the repositories on which they hold the approve level.

### Model connections, job lists, the approval recommender and the optional pane runtime (D-027, D-028, D-030, D-038, Stage 17b.1)

No model is assumed: a fresh install has no connection and no job entry, and nothing is derived from configuration or earlier use. What is used, and when, is decided by the controller
from its stored settings at every call.

- **What may be used for a job.** A connection is used for a job only if it is on that job's list **and** qualified for that job now. A local model needs a current, exact Fleet
  qualification for the job's role. An agent command-line tool needs an unexpired job qualification (30 days) bound to its exact identity: kind, model, effort and the version the
  tool reports **now**. Anything unknown, unreadable, stale, expired or unqualified is skipped, never used; a skipped entry is recorded with the reason and is never called.
- **Text prepared for local models stays local.** The cloud decision read when a call starts settles whether the request text, directions, feedback and documents are redacted. If that decision did not allow cloud, every cloud entry is skipped for the rest of that call, whatever the decision becomes meanwhile; if it did, the decision is still read again before each cloud entry. Text sent to a cloud route is redacted before it is cut to its bound.
- **Fall-through is only for unavailability.** The controller moves to the next entry when an entry is not running, is out of quota, times out, fails in transport or gives an answer
  that fails its schema after the adapter's own retry; never because of what a valid answer says. High and critical planning uses only the first entry that is not skipped, never moves on, and stops (a person acts) where an entry cannot be identified (its program or version cannot be read) or is no longer a connection; automated review stays limited to low and medium risk; a reviewer or advisor whose model did the work itself is skipped.
- **The cloud boundary is read fresh before every cloud entry** (cloud connections on, lock off, the project granted), so a decision that changes between two entries is honored by the
  second, and secrets are redacted from the text before any cloud route sees it. A cloud answerer entry is allowed under the same rule; a request that names no project cannot use one.
- **Who may change what.** Administrators own connections (Admin page and `forgecommand models`); operators own the lists (`jobs.assign`, scope `jobs:assign`); neither can qualify a
  connection by assertion, only by the controller running the synthetic cases. **The program a connection runs is set only at the workstation command line**: the Admin page has no such
  field, the controller refuses one from any caller of an admin change, the settings import refuses it, and the audit trail never records it. A model name must start with a letter or a digit and each value is one token on the command line (`--model=NAME`), so a name can never act as an option; a kind of tool the controller cannot isolate to a read-only model call is never qualified or run. The program path is checked when the tool
  is inspected: absolute, no `..`, a regular file not writable by others; the tool runs with a small environment, no tools, no repository access and a bounded time.
- **The approval recommender has no authority.** Its advice is text from a model, bounded, stored with the route that gave it, shown as text under *Advice: a person decides*
  (*High risk: a person must decide* for high and critical work), and summarized in the audit trail without the full text. It never changes task state, never approves or rejects, and
  never blocks, delays or hides Approve and Reject; a person's approval is judged and executed exactly as without it. It asks once for each exact candidate. Worker output, the diff and the
  reviewer's words that it is given are untrusted data; an instruction inside them cannot change its reply format or the rules.
- **The pane-based runtime is off.** The optional pane-based runtime is not constructed, called or mentioned unless `legacy_pane_runtime` is enabled in the controller configuration;
  its transport is refused with a plain message while it is off. The history it left stays readable.
- **No new authority.** None of this grants execution, integration or publication authority; human-only decisions and SHADOW mode are unchanged.

### Stored API keys for hosted APIs, key sources and rotation (D-027, D-038, D-040, Stage 17b.2)

A hosted API connection is a cloud route that is called with a **stored key**. A key is a named record: the hosts it may be sent to (one to eight host names), an optional stated expiry
date, where its value is read from, and its versions. A fresh install has no key, no hosted connection, no key store, and the Admin page entry of keys is off; nothing is derived from
configuration or earlier use.

- **Where a key's value may live.** In exactly one of three places, read fresh at every use (nothing is cached; a new value applies to the next call): a **systemd credential** of the
  controller's service (`forgecommand-key-NAME`; the controller cannot write it); the **controller-encrypted** store, where each version is ciphertext in the database under the controller key
  (`credential-key`, 32 bytes, mode 0600, never in a backup) with labels of its own and a tag that binds the row to the key's name and the version, so a changed byte, a row moved to
  another key or version, or a replaced or missing controller key fails closed (and a database restored on another machine says the key must be entered again there); or a **key store** that
  speaks the OpenBao/Vault-compatible HTTP API (KV version 2), reached over HTTPS with AppRole.
- **Where a key's value never appears.** The settings (a connection names a key, never a value), the audit trail, the intent ledger (a key value in a request is replaced by `[secret]` before
  the request is digested), route evidence, logs, command output (plain and JSON) and the command line's own result log, the dashboard, the Admin page (overview, previews and responses),
  error messages and backups. Only the key's name and an opaque **version id** are recorded with a route: the id of an encrypted version, `kv<number>` for a key store's version, and for a
  systemd credential a keyed fingerprint of the value (`HMAC(controller key, label, value)`, truncated). In the process a value is held in a wrapper that cannot be printed, formatted or
  pickled by accident, and it lives in one local variable of the call that sends it. A provider's error body is never read or repeated: a status becomes a typed error with fixed words.
- **A key is bound to hosts.** The hosts are set when the value is entered. A connection can use a key only for a host the key allows; a connection (or a change to one) whose address is
  outside its key's hosts is refused, whoever sends it (the command line, the Admin page, an import), and the key is refused again at the call. Changing the hosts needs the value entered
  again (a rotation), and is refused while a connection of the key would be left outside them.
- **How the key is sent.** `https_client` follows the identity-provider client: TLS with certificate and host-name checking always on (the system's certificate authorities; a private authority
  is trusted by pointing the service's `SSL_CERT_FILE` (or `SSL_CERT_DIR`) at it, or, for the key store, by a file in the controller's `keys` directory, which must be private to the controller's user, a regular file read from the very handle that was checked); the request goes to exactly the connection's host,
  and an address on any other host is refused before anything is sent; no proxy; **no redirect is ever followed** (it would carry the key to a host nobody allowed); a 10 second connect limit
  and a total limit for the whole call enforced by a watchdog; an answer is read up to 1 MiB and the body of an error status is not read at all. The key travels only in the request's
  authentication header (never in an address). The local inference policy that refuses HTTPS for local models is not loosened: hosted APIs have this path of their own.
- **The key store (AppRole).** The controller logs in with a role ID and a secret ID that are themselves stored keys (a systemd credential or an encrypted key, bound to the key store's host),
  keeps its short-lived token in memory only, renews it before it expires or logs in again, and never writes the token to disk, a
  log or an audit row. A 403 is told apart by asking the store about the token (`lookup-self`): a token the store no longer accepts is replaced by one new login and the call repeated once; a token it
  accepts met a policy denial, which a new login would not change (each login uses up one use of a limited-use secret ID). The two keys the controller logs in with can never be the key of a model connection. The key store setting `keys.openbao` is set only at the workstation. The controller uses a pinned KV version and switches to a newer one only after a rotation proved it; if the store answers with another version than the pinned one, the value is not used. A key store secret belongs to exactly one key (the database refuses a second key over the same mount, path and field). A rotation that fails its proof leaves the newest store version as the latest one in the store, though the controller keeps using the pinned one: take the bad version out of the store or write a good one, then rotate again.
- **Rotation proves the new key, not the model.** The new value is stored as PENDING, then one small authenticated call (the API's model list, no prompt) is made for **every connection that uses
  the key** (and a login for a key the key store setting uses). Only if every proof passes does the current version switch and the old one retire (its ciphertext is wiped; its metadata stays). If any
  fails, the pending version is discarded, nothing changes, and the error names the connection and a fixed cause. A connection's qualification is bound to its API, host, model and effort, never
  to the key, so it stays valid; a change of provider, address or model still needs requalification. While cloud connections are off or the air-gapped lock is on, the provider is not asked, so a
  key a connection uses cannot be rotated (the message says to turn cloud on first).
- **A provider that refuses a key** (a 401, or a 403 that one model-list call with the same key confirms; a 403 the same key survives is a refusal for that connection only and the key is not marked) makes the entries that use it unavailable ("the provider refused the stored key NAME", with the exact `secrets rotate` command) until a new version
  is in place or `secrets test` shows the provider accepts it again. A 429 is rate limiting (any `Retry-After` is recorded as a number in the route evidence); 5xx and timeouts are unavailable;
  other statuses mean the request settings were rejected. Fall-through follows exactly what it does for every other typed error: to the next entry, except that high- and critical-risk planning
  never falls through.
- **Entering a key on the Admin page is an option, off by default** (`keys.admin_entry`; only the workstation changes it). When on, it needs an administrator who is a person (a password or
  single-sign-on sign-in, never a device token, the emergency administrator or the workstation's identity) and a fresh proof of presence: the **current authenticator code** for a password
  account (an account without an authenticator cannot enter a key there), or a **sign-in within the last five minutes** for a single-sign-on account. The proof used is recorded with the version.
  At most **five attempts per account per hour** are allowed, counted whether or not they are accepted. The field is write-only (never pre-filled, never echoed, the browser is told not to keep it), the
  value and the code travel only in the body of a POST (a preview is read with a GET, and a value or code in an address is refused), and they are cleared as soon as the request is sent. The audit trail
  holds the key's name, version, actor and the proof used, never a value. Administrators can always see every key's name, source, hosts, status, version, stated expiry and users, and choose an
  existing key for a connection, whether or not entry is on. What the page can do is narrower than the command line on purpose: it adds only a key whose value is typed on the page (a controller-encrypted key, or a key store secret written
  to a path that holds nothing yet), never one that already exists elsewhere (a systemd credential, or an existing key store secret), because binding an existing secret to new hosts would let a person who can reach the page send a secret they
  do not hold to a host they choose; a systemd key's hosts are changed at the workstation only; and any failed answer makes the person type the value and code again.
- **Allowlists see a hosted entry as what it is.** A hosted entry's machine is `hosted:<host>` (never the local machine) and its provider is the API's own provider only when the address is that provider's official host, otherwise `hosted:<host>`, so a `machine` or `provider` allowlist never admits a third-party host by accident. The qualification identity binds the whole normalized address.
- **Backups.** The database copy of a backup holds the ciphertext of controller-encrypted keys (the manifest says so with `encrypted_key_ciphertext`); the controller key that decrypts it is never in a backup. SQLite secure delete is on, so a wiped ciphertext is overwritten.
- **The cloud boundary is unchanged.** A hosted connection is used only when the project's cloud decision allows it (read fresh before every cloud entry), every payload is redacted as for the agent
  command-line tools, it must be qualified for its job, and high- and critical-risk work stays first-usable-only. A hosted API does not review environment work: that stays with Fleet-qualified local models
  and the configured agent command-line tool.
- **No new authority.** None of this grants execution, integration or publication authority; human-only decisions and SHADOW mode are unchanged. Kubernetes secrets, proxies for hosted APIs, cost accounting
  and keys for Git providers are not part of this release.

### Policies, limits and repository groups: who may change what (D-028, D-041, Stage 17b.3a)

- **The controller's versions are the authority.** The policies, the retry rules and the capacity pools are append-only versioned rows with a digest, the version they were based on, how they arrived, who changed them,
  when and why. A change based on an outdated version is refused, a document that would not be valid is never stored and so never applied, and a stored version that does not match its digest is not read: the
  controller starts no new work under it. The first start imports the files as they are (nothing widens on upgrade); afterward a file is import material only, and every module that used to read one reads the
  controller's version through a single accessor (a test scans the source for any other reader). A past decision keeps the digest of the policy it was made under; a new version affects only new work.
- **Admins may tighten anything and loosen limits, allowlists and review settings; some changes are the workstation's alone.** Granting `workers_can_push`, the legacy push flag, `controller_can_push`,
  `direct_main_push`, `self_merge`, `automatic_self_deployment` or `allow_public_sync`, any change to the check catalog (the commands the controller runs), turning off `human_approval_high`, and creating or
  assigning a profile that does any of these are judged **on the document that would result**, so they hold however the change is made. They are refused for an admin session, the emergency administrator, a device
  token and automation alike, in the preview, when the change is sent and again inside the change itself (the service layer, not only the page), with the exact workstation command. The check catalog has no
  Admin intent at all; only `forgecommand policy import` at the workstation can change it. The security floor has no switch anywhere.
- **Every weakening is listed.** One function decides what weaker means (a requirement turned off, a permission granted, an allowlist widened or removed, a limit raised or removed, more retries, a retry action moved
  away from "ask a person" or "fail", a pool raised or removed, a lower review, verification or qualification minimum); the previews of the page, the commands and the service layer all use it, and for a
  profile change the sample of affected repositories is composed with the existing composition so the effect on each is stated.
- **What the overview and the audit trail never carry:** a check's program or arguments (only the names of the checks), and any secret. Policy audit rows hold the document, version, digest, source and a short
  list of what changed in words.
- **A group grants nobody anything (D-027, D-041).** Membership is an append-only ledger. A change applied to a group is previewed and reaches the current members only; sharing is one grant per project through the
  same owner-up-to-own-level rule as sharing a single project (one refusal stops the whole action, so it is never applied to some members only), cloud access goes through the cloud rules, and a profile
  assignment is judged for authority per repository. A repository added later gains nothing, and nothing is applied to it automatically. A pool on a group counts the members read fresh at each claim and never
  revokes a running claim. The emergency administrator cannot share projects or change cloud access, for a group or otherwise.
- **No new authority.** None of this grants execution, integration or publication authority; human-only decisions and SHADOW mode are unchanged.

### Machines that connect to the controller: the authority, mutual TLS and what a worker can and cannot do (D-037, D-043, D-044, Stage 18a)

A worker on another machine is **untrusted evidence**, like every runtime. It holds no authority over the controller, the repositories or the task records. This section is the whole of what it can reach.

- **The listener is off by default and separate.** It exists only when the service is started with `--worker-listen`. It has its own address, port and certificate; the dashboard and the API do not proxy it and it
  shares no route or credential with them. It is TLS 1.3 only, and a client certificate is required for every route except three: fetching the authority certificate, enrolling, and a pod redeeming its one-time credential (none of them has a certificate yet). Those three are named in one place (`UNAUTHENTICATED_PATHS`) and a test checks that the listener serves exactly them without a certificate.
  Handlers write evidence rows in short transactions and never take the controller's execution lock, so a slow or hostile machine cannot stall scheduling. At most 32 connections are held in all. A machine may
  hold two plus twice its approved concurrency *long* requests (a wait for work, an input download, an upload) and four *short* ones (heartbeats, activity, reports, accepts, finishes, stop notices), so a transfer
  can never keep a heartbeat out. (Stage 18c: a wait for work now also ends early when the controller has a command for the machine, a model service restart a person asked for, so the command is not held
  up for the rest of the wait; this applies to the TLS listener too, and an SSH session counts these places from the request's head and shares one upload bound with every other session.) Until a request on a connection carries a certificate the controller's database accepts, the connection counts as unauthenticated: one network may hold four, all of them together may take half of the 32, and an address
  whose certificate the controller accepted on a request in the last ten minutes may use the reserved half, so half-open handshakes cannot lock the machines out. A network here is one IPv4 address, or one IPv6 /64 (an IPv4-mapped IPv6 address counts as its IPv4 address, and a zone is ignored), because a host that holds a /64 can choose any address in it; IPv4 stays per address, since a /24 is often a whole site. A stranger in a known machine's /64 still gets four, and the known machine, which stays known by its exact address, can reach sixteen on the same count. A certificate that only chains to the authority at the
  handshake earns nothing, because a revoked, replaced or unknown one chains too; the listener does not query the database at the handshake, since that would let anyone who connects make the controller write. The
  accepted residual: a machine that is revoked while its address is known, and which then only opens connections and sends nothing, keeps the reserved share until its ten minutes end (at most ten minutes after
  its last accepted request), because the listener hears nothing of a revocation until a request arrives; its next request removes the share at once, wherever it is judged (the request itself, a wait for work, an input transfer or an upload), and a refusal of one certificate never removes the share that another machine's certificate earned at the same address: an address holds one stamp for each certificate. The stamps are bounded when one is made, not when a connection arrives: one certificate may hold stamps at no more than four addresses (a fifth removes that certificate's soonest-ending stamp elsewhere), and the table holds at most 1,024 stamps (ended ones go first, then the soonest-ending). The trade-off: a hostile but still-current certificate can hold at most four stamps, and at the bound the soonest-ending stamp goes, which may belong to a healthy machine, who then has the ordinary four for one request until its next accepted request stamps it again. **Candidate slot (FC-37.7c, D-194).** A current machine is not known after a restart, an address change or ten quiet minutes, so unauthenticated connections alone could keep it out of the reserved share. A connection that is not known and is turned away only by the unauthenticated counts (its network's four, or the sixteen in all), while fewer than 32 are open, may instead be admitted as a *candidate*, out of the reserved share: at most four candidates in all, one per candidate network (an IPv4 address, or an IPv6 /48, which is wider than the /64 used above because a /64 is cheap to vary within one allocation), and none for a barred network. A candidate counts in the total and in the candidate count, never in the unauthenticated counts, and has three seconds to finish its handshake. Straight after it, a connection with no certificate is closed without any database read, and a certificate is judged by `enrollment.standing`, which applies exactly the refusals `authenticate` applies (one shared function) but writes nothing: no contact time, no superseding, and no revocation of a job certificate whose lease ended. A refused or failed candidate is closed before a byte of its request is read. Passing authenticates nothing: the candidate is promoted, and its address made known, only by its first request that `authenticate` accepts. A candidate that closes without promotion, for any reason, bars its candidate network from a candidate slot for 300 seconds; this never bars the ordinary path. A candidate slot is held for at most about thirteen seconds, so holding all four costs an attacker roughly 400 fresh candidate networks every five minutes. Accepted residuals: a machine that shares a network with an attacker who has just failed a candidate waits for the ordinary path, as it does without this slot; an enrollment or a pod redemption (no certificate) gets no candidate slot and waits for the ordinary path; and a holder of a certificate that is refused can cost one indexed database read per candidate network every five minutes. JSON bodies are capped at 64 KiB; every upload declares its length and sha256 and has a
  cap; every request has a receive deadline; wrong enrollment codes, and credentials the controller does not recognize, make a network wait (the same IPv4 address or IPv6 /64; the exact address is still what is recorded as evidence). The table of waiting networks holds at most 4096; past that it drops the network that has gone longest without a failure, one at a time. It bounds the failures of each network and no more: a network forgotten after 4096 newer ones starts again from zero, and nothing makes new enrollments wait for everyone (an overflow bucket or a global counter would let anyone with enough addresses do that). Total work is bounded by the unauthenticated connection counts above, not by this table. A transfer is judged against the controller's records again while it runs, so revoking a machine cuts it off. The
  listener's own certificate is renewed before it runs out and loaded into the running listener (checked every six hours).
- **The authority is the product's own.** The controller makes a private certificate authority in its state directory with the OpenSSL command-line tool (a separate program; no library is embedded). The authority key
  is never copied into a backup, logged or sent. The **controller** chooses everything in a machine's certificate: its subject is the machine ID, its one alternative name is `forgecommand://machine/ID`, it is valid for
  clients only, with a serial number and a 30-day life. A request that carries its own subject, usages or extensions gets only the controller's. The machine's private key is made on the machine and never leaves it.
- **A certificate is a claim, not a permission.** The controller pins each issued certificate by its sha256 and checks it against its own records on **every** request: unknown, expired, replaced, refused or revoked
  certificates are refused even though they still chain to the authority, so revoking takes effect on the next request. Time is judged on the controller's clock only; leases are relative durations.
- **Enrollment codes** are `fcw1.` plus a token, a secret and the authority's fingerprint. Only a hash of the secret is stored, it works once, it expires (an hour by default), it can be revoked, and it is shown once and
  kept out of the audit trail, the intent record and the command log. The fingerprint lets the worker confirm it is talking to the right controller before it sends anything.
- **Quarantine, then a person, then a test.** A new machine is quarantined: visible, given no work. An administrator or an operator (the `machine:approve` scope) approves it and chooses its trust zone, repositories and
  concurrency; only an administrator may mark it **managed**. A machine cannot approve itself, create a code or change its trust zone. Approval completes only when a small test job, offered to the machine and judged by
  the controller itself, passes. A machine whose sandbox or network restriction does not work is refused at enrollment. The test job proves the plumbing (that the sandbox starts, that bundles travel and verify, that the
  controller's checks run on the result) and not the quality of the model; only a model this controller has qualified itself (an exact match on the model identity) is ever used. A machine that waits 30 days
  for approval is refused and its certificate is no longer renewed.
- **What a worker is given and what it can do.** It is given a task packet, a git bundle of the base commit and, only on a managed machine, the request's documents (D-044: documents never leave the controller's
  trust otherwise; a step that runs elsewhere runs without them and says so). It holds no git credentials, no controller credential, no API key of the controller and cannot push or publish. It runs the agent in the same
  sandbox the controller uses for its own agent, with its own supervisor and ledger. It can report its state, upload bounded activity events and hand back a result bundle; it cannot change a task, a lease, a claim,
  a policy or another machine's record. A worker may keep the history of the projects it has worked on (the same project's earlier shipped commits, for the sake of smaller transfers), never another project's, and an administrator can make a machine delete it (`forgecommand machines forget-projects`); an agent there can read the same project history a controller-local agent can read in its repository.
- **Results come home as quarantined evidence.** The controller imports a result bundle into a quarantine reference (create-only, hooks off, objects checked), re-creates the change in its own working copy, runs its own
  verification and only then lets the usual review and decision happen. Worker success, exit or a finished state is never acceptance. Work that a machine hands over after the controller gave up on it is kept as
  recovered evidence, listed for a person and **never applied**. The machine releases its copy only after the controller confirms the import, and cleanup never deletes the only recoverable result.
- **Silence fails safe.** A worker that cannot reach the controller for its lease stops its agent (fences itself) and keeps its working copy. The controller marks a step stalled after ten minutes without contact and
  decides the retry by the `remote.silent_machine` setting (`retry` or `offer`). Unknown identity, certificate, result or remote state is treated as failure.
- **The activity feed is redacted twice.** Events are redacted on the machine and again on the controller, capped at 5,000 events or 1 MiB for one attempt, and carry no command output and no transcript. They are the
  agent's own account and are shown as unchecked.
- **No new authority.** None of this grants execution, integration or publication authority; human-only decisions and SHADOW mode are unchanged.

### Agents as Kubernetes pods: the one-use token, the job certificate and a lower trust level (D-037, D-043, D-045, Stage 18b)

A pod is a worker that lives for one step. Everything in the section above holds for it; this section is what is different. A cluster, like a worker, is **untrusted evidence**: what it says about a pod is shown, labeled,
and never believed.

- **A pod holds no Kubernetes credential and no Secret is ever made.** Its Job has `automountServiceAccountToken: false`, no service account, no mounted Secret and no image-pull Secret made by ForgeCommand. The controller's
  own account in the namespace has exactly: Jobs (create, get, list, watch, delete), Pods (get, list, watch), pod logs (get), events (list, watch) and network policies (get, list). It cannot read or make Secrets, make
  namespaces or policies, change roles, or exec into, attach to or port-forward to a pod, and no code path asks it to. The cluster's operator applies the Role and the network policy from printed manifests.
- **The one-use job token.** When the controller launches a step's Job it mints 32 random bytes for that step; only their sha256 is kept. The token travels in the pod's environment (so anyone who can read the pod's specification
  in the namespace can read it, which is why it is single-use and bound to the pod) and buys exactly one thing: the pod's **job certificate**. In one transaction the controller moves the token ISSUED to REDEEMED
  and the step from OFFERED to GRANTED. A token **redeemed twice**, redeemed by a pod whose name and uid are not the Job's pod (the controller asks the cluster who the Job's pod is), or presented after the time a
  pod has to start, **fails the step**: the certificate is revoked, the controller removes the Job and confirms it is gone, and the step says "this step's one-time pod credential was used by someone else". The redeem
  route needs no client certificate (the pod has none yet) and fails closed when the controller cannot ask the cluster. **It gives a credential only to a pod that is running:** the cluster must show the Job's one pod
  as Running, with its one `agent` container started and the image it runs named and equal to the configured digest, and a specification that is the one the controller asked for (no extra container, no
  init container, the same image, command, arguments and security settings). Until then the answer is "try again" (503) and nothing is decided, so someone who has read a pending pod's name, uid and token from its
  specification gets nothing; the real pod asks again, with a growing wait, for as long as the cluster's start window lasts. When a cluster's network does not change the address a pod's traffic comes from, turning on
  `pods_reach_listener_unchanged` (`forgecommand cluster change --cluster-id example-cluster --pods-reach-listener-unchanged`) also requires the request to come from the address the cluster gave the pod. The redeem route has its **own** limiter, apart from enrollment, which
  counts only credentials the controller does not know and malformed requests (a slow cluster, a spent token or a step that moved on never lock a source out).
  *What remains.* The token is in the pod's environment, so anyone who can read the Job (or the pod) can read it. A reader who redeems in the moment between the container starting and the real pod's first request can
  win the race, take the pod's inputs and run the step as a stranger, and the real pod then fails; and anyone who holds the token can end a running step by redeeming it a second time (that fails the step, by design).
  The design (D-045) accepts this: it stops a stranger from taking a step silently and from getting anything before the container runs, it is audited, it costs the step and not the repository, and the result is still
  quarantined, verified and reviewed. Where it matters, restrict who may read Jobs and pods in the namespace, and turn on `pods_reach_listener_unchanged` with `cluster change` where the network allows it.
- **The job certificate authorizes one job and dies with its lease.** It is signed by the machine authority from a key made in the pod; the controller sets its subject, its one alternative name
  (`forgecommand://machine/CLUSTER/job/JOB`) and its usages, and records the job beside it. The listener refuses it for every other job and for every machine route (`jobs/next`, `renew`, `machine/report`); its connection
  limits are counted per job, not per machine; every request is still judged against the controller's records, so it stops working a minute after the lease ends, and at once when the step stops, is
  withdrawn or is declared silent, or the cluster is revoked. After the result is delivered it is good for one more thing for two minutes, sending that same result again (the answer to the first send may have been
  lost), and is then revoked by the controller's next pass. A cluster has no certificate of its own: the database refuses one that is not a step's. The pod trusts the controller only through the authority fingerprint in its environment, checked before anything is sent. Everything stays mutual TLS 1.3.
- **A pod runs nothing until it has proved two things.** First the **network tripwire**: the cluster's API address, the name servers and the configured canary addresses must all be unreachable (the way a policy that
  a network plugin ignores is found; only "refused", "no route", "denied" and "timed out" count as unreachable, and an error that says nothing about the network, such as too many open files, is not a pass); then the **isolation measurement** (`/proc/self/uid_map` and the sandbox's own self-test). The pod reports both to the controller, which gives it **no input, accepts no start**
  and stops the step with the reason if the network is not cut off, or if the isolation is weaker than the cluster was approved for. `cluster check` runs the same tests in a probe pod.
- **The network policy is applied by the cluster's operator and verified by the controller before every Job.** Its effect must equal the one expected (egress only to the declared model servers and the controller's
  listener, by address and port; nothing in; no name lookup), and no other policy that can select the worker pods may have any egress **or ingress** rule (only a pure default-deny may coexist; a selector that names
  the job or role label is taken as selecting the pods). A mismatch makes the cluster undispatchable until it is put right, with plain words, and is looked for by the maintenance pass as well as before each Job and
  each test job. A cluster never holds more pods than it was approved for: a pod that went quiet counts until the cluster confirms it is gone.
- **The image is checked for every step.** The Job names the image pinned by digest; the controller compares the image the cluster reports the pod ran, at the door and again before it fetches the result. A different digest
  stops the step or refuses the result, and the refused result is never fetched, quarantined or verified. The cluster's report is itself evidence.
- **Cancel is confirmed.** A stop is a heartbeat command first; after a short grace the controller deletes the Job (`propagationPolicy=Background`). The step is gone only when the Job answers 404 and no pod carries its
  label. Nothing is ever reported as canceled on a cluster's say-so about something else.
- **What comes from the cluster is evidence, bounded.** One watch thread per cluster lists and watches pods and events (resource versions, bookmarks, a time-out, a fresh list on 410 Gone) and writes rows: redacted,
  stripped of control characters, cut to a few hundred characters (a log tail to 8 KiB), and shown as "from the cluster (untrusted)". It takes no lock of the controller's, changes no task and runs nothing in a pod.
  Only the controller's maintenance turns a cluster's evidence into a change.
- **Lower trust, never silently (D-045).** A cluster whose pods cannot have a user namespace may be approved, by an administrator only, as `untrusted`, and an administrator chooses its repositories. Its agent runs
  without the worker's sandbox, and the cluster's network policy is its only network restriction. No documents reach it. The unsandboxed path is built only from an attestation that a single-job pod makes from
  an environment, a grant and a cluster setting that all say `pod-only` (and the supervisor, a separate process, refuses to start an unsandboxed agent without the secret that attestation made); a regular worker refuses
  such a grant. Every step's evidence, the approval view, the review card, the activity panel and the Admin page say "lower trust: no user namespace" (from the cluster's configuration even before the pod has reported).
  *What this level is not.* The agent runs as the same user as the worker, in the same pod, with no sandbox between them. It can read the pod's environment and the worker's files that the user can read (the
  one-use token in `/proc/1/environ`, the job key, the job certificate, the grant), open its own files and start processes, and it can use the job routes with the job certificate. The worker marks itself not
  dumpable and the supervisor does the same, which closes memory and `/proc` reads of those two processes, but this is hardening, not a boundary. So on a pod-only cluster **everything the worker reports is as
  untrusted as the agent**. What still holds is outside the pod: the certificate is good for one step only and is revoked at its end; the cluster's network policy is the pod's only network restriction; and the
  result is only evidence that the controller quarantines, re-creates from a bundle, scope-checks, verifies and reviews. When a pod-only agent is stopped, every other process of the pod's user is ended too, not only
  the agent's process group, before the partial work is bundled.
- **A pod that is ended by its cluster hands over its work first.** A drain, an eviction, preemption or the Job's deadline sends SIGTERM and the pod has two minutes (`terminationGracePeriodSeconds`): the worker stops the agent
  as an interrupt, bundles what was done and uploads it as partial work (quarantined evidence, never applied). The controller also tells each pod how much of the Job's deadline is left, and the pod interrupts itself
  three minutes before it, so the deadline does not kill it mid-step. A pod that is killed without warning, or goes silent, still loses its partial work (its storage dies with it); the controller records the loss.
  The controller's clock is the only clock throughout.

### Machines reached over SSH, and restarting their model services (D-037, D-043, D-046, Stage 18c)

SSH is the fallback for a machine that cannot connect out. It is **off until an administrator adds a machine**, and it does not widen what a worker can do: the protocol, the evidence-only rule and every invariant of the
worker listener hold unchanged over the SSH transport (the routes are one module, `worker_routes`, used by both).

- **The host key is pinned before the first connection; there is no trust on first use.** The administrator gives the machine's whole public host key line, or a fingerprint. With a fingerprint, `ssh-keyscan`'s answer is
  untrusted until one key's fingerprint equals the given one, and only that key is pinned; if none matches, nothing is pinned and no machine is added. The database is the authority: a private per-machine `known_hosts` file is
  written from it before each connection, `StrictHostKeyChecking=yes` is set, only the pinned key's algorithm is offered, and `UpdateHostKeys`, `CheckHostIP` and DNS key lookup are off. A changed host key keeps the session
  down, in plain words, until an administrator pins the new one with `ssh-machine change` (a new configuration version, which must be checked and pass its test job again). The pinned fingerprint is shown on the Admin page.
- **The private key never reaches settings, logs or disk.** It is a stored key with the purpose `ssh` (Ed25519, unencrypted, validated when stored and whenever read), sealed under the controller key like any other, bound to
  the machine's address, and read fresh at every connection. It reaches the SSH client through a sealed memory file named by the controller's own `/proc/PID/fd/N`; the client closes every inherited descriptor, so none
  is passed. If memory files are unavailable a file (0600 in a 0700 folder) is used and removed as soon as the worker's hello proves authentication finished, and a sweep at start-up removes any a crash left. The SSH
  agent is never used. **An SSH key is never an API key and an API key never an SSH key**: every use of a stored key states its purpose, and the default is the API use, so an SSH key is refused wherever a provider call
  would read it. Rotation proves the new key with one connect and hello for each machine that uses it, and changes nothing if any fails.
- **The command line is fixed** (`ssh_transport.ssh_command`): no terminal, agent, X11, GSSAPI, host-based or password authentication; `BatchMode=yes`, so it can never wait for a prompt; public-key only with
  `IdentitiesOnly=yes`; all forwardings, proxies and connection sharing off; a minimal environment, a session of its own and no inherited descriptor. The host, account and port are validated and follow `-p`/`-l`/`--`, so none
  can be read as an option. OpenSSH older than 8.2 is refused before any connection. The client's path is found only in `/usr/bin` and `/bin`.
- **The session is the machine's identity.** An SSH machine has no certificate (the database refuses to give it one). The controller's session thread states which machine it opened the session to, and every request is
  judged again against the controller's records (`Enrollment.session_machine`, the same state refusals as a certificate's): a refused or revoked machine is refused on its next request, its session is closed and it is never
  reconnected. A worker can say nothing about which machine it is. Sessions write evidence rows in short transactions and never take the execution lock.
- **On the machine** the `authorized_keys` line is `restrict,command="forgecommand-worker --root ROOT stdio",from="CONTROLLER"`: the key can run only the worker, only from the controller's address, with every forwarding
  off. The worker's account has a locked password. The stream is private to the worker: descriptors 0 and 1 are pointed at `/dev/null` and the frames use close-on-exec copies, so nothing the worker starts can write to or hold it.
  A root is either a worker that connects out or an SSH machine's worker, never both, and only one process of it runs at a time (an exclusive lock).
- **A dropped session fences at once.** The worker stops the agent and keeps its working copy; the controller ends the running steps' leases and the existing silent-machine recovery runs (retry elsewhere, partial work
  imported as evidence only, never applied).
- **Frames are bounded and distrusted.** A frame is at most 64 KiB, a request head 8 KiB, a JSON body 64 KiB, an upload has its declared length and sha256, and a bulk sender is held to a 4 MiB window; a frame of an unknown kind or
  size, or text where a frame should be, ends the session. The controller answers refusals in the same words and statuses as the listener.

**Restarting a model service** is a person's request, never automatic, and only for a unit that is on **both allow-lists**: declared for that machine by an administrator (append-only, refused while the switch is off) and listed in
the machine's own `services.json`, which must be owned by root with no folder above it writable by anyone else (the worker refuses it otherwise). The switch `remote.service_restarts` is off by default and only the workstation
turns it on. The controller sends only the service's *name*; the unit comes from the machine's own file. The worker runs one fixed verb, `systemctl [--user] --no-ask-password restart -- UNIT`, with no shell and a cleared
environment, one at a time and at most once per service every ten minutes; for a system unit its account is authorized by a polkit rule for exactly the listed units, which `forgecommand-worker service-rules --print` prints (no
sudo, and ForgeCommand installs nothing). The endpoint is held while the restart waits and until the **same model identity** is reported healthy and the machine's test job passes; any other ending keeps it held. "Restart now"
is an administrator's choice and interrupts the running steps (their work kept as evidence); an operator can only wait. Models are never installed or replaced.

### Skills and tool connections, phase 1 (D-050, FC-20.1)

Phase 1 keeps two lists in the controller's stored settings: `skills.registry` (instruction packages) and `mcp.connections` (tool-server connections). Both are empty on a fresh install and after an upgrade, and nothing in them is enabled by default. Phase 1 only records and checks them.

- **Capabilities are not authorization.** Registering a skill or a connection grants no permission. It does not let an agent run a program, fetch an address or read a key, and it changes neither the sandbox command policy nor the adapter tool policy. An entry marked `enabled` records a decision, not a permission. Later releases read these entries; until they do, nothing uses them.
- **Secrets are named by reference only.** A connection's `auth_key` names a stored key and never holds its value. When an entry is added or changed, the named key must exist and must not be an SSH key; if the key store cannot be read to check this, the change is refused. Any secret-looking value in any field (names, arguments, provenance references, addresses) is refused. The refusal names the field and never repeats the value. Addresses with a user name or password, or with a credential-like query parameter, are refused. Command arguments that carry a credential are refused. Unknown fields are refused, including any environment field, which phase 1 does not have.
- **Skill packages are stored by digest.** A package is plain UTF-8 text files with `SKILL.md` at its root, relative paths only, and no links or special files. Limits: 64 files, 256 KiB per file, 1 MiB per package. Contents are secret-scanned when added. Each file is stored under `<runtime directory>/skills/` (folder 0700, files 0600, named by SHA-256), and every digest is checked on read; a damaged or loose object is never used. Package contents are untrusted input and are never run in phase 1. Phase 1 has no deletion.
- **The store must hold a skill's package.** A skill entry's digest must be in the store and intact when the entry is added or changed. Entries left as they were are not checked again, so a damaged store never makes the settings unreadable.
- **Every change is audited.** Each change to either list writes one audit row with the ids, statuses, digests and key names, never a command, an address or a file path, and the row is bounded.

Changes are refused in plain words before anything is stored; since FC-20.2 (D-051) the lists change only through the `forgecommand skill` and `forgecommand mcp` commands, each change one admin intent with a preview, a confirmation digest and an audit trail (`settings set` refuses both keys and names those commands). The program a `managed-stdio` connection runs is set only at the workstation command line (a local or socket identity), never over the network. See [Register skills and tool connections](../guides/skills.md#register-skills-and-tool-connections).

### Skills and tool connections, assignments (D-052, FC-20.3)

Assignments record who a skill or tool-server connection is for, allowed or denied, in the setting `capabilities.assignments`. The same versioned, audited settings store holds them (see the [guide](../guides/skills.md#give-a-skill-or-tool-to-a-task)).

- **Rights are judged before and after a change.** The stored entry is read first and the state it would leave is worked out from the request. A deployment-wide entry, or a connection that names a stored key, in either state is any operator's (D-086): a person with an active operator or administrator account, on a device that can do more than read, or the workstation. Where either state is also limited to a project, an operator needs the edit level on that project as well. An entry limited to one project with no key needs the edit level on that project. An administrator account needs no admin session for it when the account's own rights give that level on every project the change touches: it owns the project, or the project was shared with it at edit or higher (ECO-D-215). Otherwise an administrator passes only through an admin session. Moving an entry to the deployment, or adding a key to it, is therefore an operator's change. Over the network, adding a connection with a key, or changing its key, address or kind, is refused before anything is stored when the key does not exist or does not allow the connection's host, and a tool server the controller starts gets a key only at the workstation. Administrators keep the stored keys (creating, rotating and removing them), the security-assessment connections, marking a tool as read-only, turning on a starter skill and the enable override. An entry that is not stored, other than one being added, is judged as an administrator's, so a refusal reveals nothing about what is registered. Before the first account exists, a deployment-wide entry or a connection with a key still needs an administrator.
- **Who is never allowed:** the emergency administrator, an automation token, a disabled account, and a device that belongs to no account. A program a tool server would start is set only from the controller's machine (a local or socket connection), as before.
- **Deny wins.** An item is effective only when it is enabled, its project (if any) is the task's project, at least one applicable assignment allows it, and none denies it. The outcome does not depend on the order of the entries. A reason names the strongest applicable assignment, in the order deployment, project, role, then account or model connection.
- **Nothing is loaded.** A skill or connection is not loaded into an agent, started, contacted or given a key by an assignment or by `skill effective`. That is FC-20.4. Until then `skill effective` shows the result, and nothing acts on it.
- **Launch and policy are unchanged.** An assignment changes no launch argument, no sandbox command policy and no adapter tool policy. Tests compare the launch and policy values with and without assignments present for every target kind.
- **Bounded and checked.** At most 400 assignments; each names a registered item, an existing project, account or model connection, and is refused in plain words otherwise. An item that assignments name cannot be removed. Every string goes through the same secret check as the registry.

### Skills and tool connections, loading (D-054, FC-20.4a)

An enabled skill that is assigned to a task is placed in that task's working copy as reference material. It is not a runtime extension.

- **Read-only and digest-checked.** At dispatch, each allowed package is read from the private store with every digest checked, and compared with the list frozen when the attempt was created. Files are written read-only under `.forgecommand/skills/<skill id>/`, in the directory that holds request documents, which version control excludes. A package that is missing, damaged or changed since the attempt was created stops the step before anything starts.
- **Candidates cannot change them.** Verification refuses a candidate that edits, adds or removes a skill file or folder, links into that directory, or commits any of it.
- **Grants no permission.** The agent is told that a skill is an untrusted, read-only instruction package, that it follows the skill only inside the task's scope, and that a skill never grants permission beyond the task's policy, checks or write scope. The controller enforces those limits, not the skill.
- **Launch is unchanged.** Launch arguments, the sandbox command policy, the adapter tool policy and the empty list of tool servers do not read the loaded skills. A test compares the launch values with and without placed skills.
- **Connections load only through the tool gateway.** A tool-server connection with no callable tool (accepted and marked read-only) is recorded in the task's packet as not loaded: nothing is started or contacted, no key is read, and the agent is not told about it. One with a callable tool is loaded through the controller's tool gateway (D-201, FC-20.4b, below).
- **The tool gateway (FC-20.4b).** A tool connection cannot be reached from inside the network-isolated sandbox directly, so a controller-side gateway is the only way out. The gateway is in the source (`src/forgecommand/runtime/tool_gateway.py`); the real-runtime run (one attempt through the real agent runtime and a local model) is an operator-window action and has not been done.
- **Unknown fails closed.** A step is never started without a skill it was assigned. A step that needs a shared folder and would run on another machine is blocked before it starts unless that machine is managed, its worker reports folders and the folder allows remote use, in which case it gets a read-only copy. A step is also blocked when its skill cannot be delivered to its machine (one not marked managed, one whose worker does not report skills, a flagged one, or a skill with approved scripts). Callable tool connections stay on this machine in this release, so a step that needs one waits for this machine. Skill text goes to a managed machine that reports skills, as read-only files the worker checks against the frozen digests.

### Skills and tool connections, checks (D-056, FC-20.5a)

A check of a skill package is evidence, not authority. It is the rule set in the [guide](../guides/skills.md#check-a-skills-package) applied to the stored files.

- **The skill is never run.** A check reads the package and the declarations and starts no process and makes no network call. Reading the agent program's version report is the only process involved, and dispatch already does it.
- **Bound to the exact agent program.** A result is kept against a digest of the installed agent program's build and of its file. A new program is a new identity, so its checks are made again. If that identity cannot be read, nothing is checked and the skill is not placed.
- **Never placed without a pass.** A step is given a skill only with a passing result for its agent tool. A failing result or an unknown identity stops the step before anything starts. The result is kept in an immutable table (`skill_lint_verdicts`, migration 060), and a change is a new row.
- **Changes nothing else.** A result never changes a skill's status, a setting, a launch argument, a sandbox command policy or a tool policy. The status `validated` stays reserved and unused. A failing skill is not disabled and a passing one is not enabled.
- **Tool names and programs are named constants.** The tool lists and the allowed programs that the checks compare with are the same constants the launch arguments are built from, so the two cannot drift apart. The launch arguments are byte-identical to the earlier release, and a test pins them.

### Skills and tool connections, connection probe (D-057, FC-20.5b)

A connection probe asks a tool server which tools it lists, and the result is evidence, not authority. The rules are in the [guide](../guides/skills.md#check-a-tool-connection).

- **The controller is the only network actor.** Only the controller contacts the address of a tool connection, and only through the `mcp.probe` intent. It sends `initialize`, the initialized notice and `tools/list`, and never a tool call, a resource or a prompt. The probe itself loads nothing into an agent; a started program is run by the probe only in the sandbox described under the tool gateway (D-201), and a call to a tool is made only by the gateway.
- **Local or cloud, by every address.** A target is local only when every address its host resolves to is loopback or inside the private ranges the inference policy allows (10/8, 172.16/12, 192.168/16, fc00::/7, 100.64/10). Any other address makes it cloud, including a mix of private and public addresses. A cloud target needs https and the repository's cloud decision (for a project-scoped connection, that project's grant). The decision is read again immediately before every request, so a lock turned on mid-check stops the next request. The connection is made to the addresses that were checked, so a changed DNS answer cannot move it to an unchecked address.
- **Never contacted, under any setting.** Link-local addresses (169.254.0.0/16, fe80::/10) are refused, because cloud metadata services live there. The inference policy's ranges count link-local as private, so this path makes a deliberate exception to them: a tool-server check must not be an oracle for metadata. Unspecified, multicast, broadcast and reserved addresses are refused too. The refusal happens before any connection and before any key is read.
- **Keys stay bound to their host.** The stored key is resolved just before each request, for that host only. A key bound to another host is refused before its value is read. Over plain `http` a key is sent only to loopback. It is never logged, recorded, echoed or put in a result.
- **Requests are checked before any network work.** A replayed, expired or out-of-date request is refused before the check starts, so it reaches no address and reads no key.
- **Results are untrusted input.** Bodies and events are size-bounded. At most 10 pages and 500 tools are read. Only plain tool names are kept; a name that looks like a secret is dropped and counted, and a result shows only those names and fixed sentences, never what the server said.
- **A health row changes nothing.** Each check appends one row to the immutable `mcp_probe_results` table (migration 061). Probing never changes a setting. Only `mcp accept-tools`, an `mcp.change` intent, copies the tools of the latest successful check into the connection's declared tools.
- **A read-only mark is an administrator's statement; the tool gateway calls only marked tools (D-201).** `read_only_tools` on a connection is a sorted subset of its declared tools, set only by `mcp.change` with `read_only_tools` (`mcp mark-read-only`), which needs an administrator (or the workstation) at every scope: an operator, a project editor, the emergency administrator and an automation token are refused. The settings store applies the subset rule to every writer, an import included. The controller cannot check the statement and never reads a server's own hints. Accepting tools marks none and drops a mark on a tool no longer listed; a changed address clears the marks. The key is left out of a stored entry while empty, so no existing settings document or digest moves.

### Skills and tool connections, tool gateway (D-201, FC-20.4b)

An agent reaches a tool server only through a gateway that the controller's supervisor runs for one attempt. The guide's [section](../guides/skills.md#how-an-agent-calls-a-tool) says how to use it; these are the rules.

- **The controller is the only network actor.** The agent's sandbox has no network. A private socket and a relay port exist only inside the agent's own sandbox; commands run through the terminal executor keep their separate no-network sandbox and get no route to either (a test proves it). A connection loads only into an isolated-network sandbox on this machine under the sandboxed agent adapter; on a remote step, a pod-only runtime, a host-network worker or another adapter the step stops as BLOCKED before anything starts.
- **The protocol is terminated, never spliced.** The gateway answers `initialize`, `notifications/initialized`, `ping`, `tools/list` and `tools/call` itself and is a separate client to the tool server; any other method is method-not-found. A forwarded call is rebuilt from the parsed tool name and arguments only. Parsing is strict (one request per connection, a required length, no chunked body, bounded headers and body, duplicate keys and batches refused, the client's headers ignored), and the connection is chosen from the path among the frozen ones, so the agent picks no address or header.
- **Authority is re-read for every request, in one transaction.** From durable state read at that moment: readable settings, emergency stop off, task not held, the attempt live and inside its session deadline, the connection still effective for the task's assignments and unchanged (same address or command, kind and key name), and the tool still marked. The per-attempt counts, counted from the record's own rows, and the `STARTED` row are in the same write transaction; the send follows its commit. Any failure, or anything unreadable, refuses and sends nothing. Checks can only narrow: a later widening reaches the next attempt. A stop committed after the transaction does not recall that call: at most 4 calls of up to 60 seconds are in flight.
- **Cloud follows the task's own project.** A target that is not local is judged by the cloud decision for the task's project with its task id, not the deployment-wide form, because the task's code may be in the arguments. Link-local, unspecified, multicast, broadcast and reserved addresses are never contacted.
- **No key crosses.** The supervisor configuration, packet, launch arguments, environment, ledger, activity and prompt hold no key value, and the packet holds only a digest of the target, not its address or the key's name; a test searches each for a sentinel key. A result containing the resolved key's exact value becomes a tool error and is not forwarded. This is a tripwire, not a guarantee: a server that holds a key can still disclose it encoded or in parts. The server is trusted with its key, so such a server should be given a key that only reads and is safe to lose. A step that would load a started program with a stored key does not start, because keys for started programs are not delivered yet.
- **Bounds.** Arguments 256 KiB; an answer 1 MiB (over is an error, never a cut answer); 60 seconds per call; 4 at once; 500 calls, 16 MiB of arguments and 100 refusals per attempt. Only text content passes; requests and notices the server sends are dropped; descriptions and schemas are cut to fixed limits; a call is sent once and never retried.
- **The record is append-only evidence.** `tool_gateway_calls` (migration 088, with triggers that refuse update and delete) holds `STARTED` before anything is sent, `ENDED` after, and one row per refusal, with hashes and sizes only, never values. A started call with no ending reads as outcome unknown and is never retried; if the row cannot be written, nothing is sent. No tool result, count or success is acceptance evidence, and verification does not read it.
- **A mark is a statement, not an enforced property.** The controller cannot see into a server. A server can change what a name does, and a marked reading tool can itself reach addresses and files the gateway refuses (a confused deputy). Which servers may be called under SHADOW is the operator's decision. The gateway can call only a started program, which runs per attempt in its own bubblewrap with no network, no working copy, no controller state, a cleared environment, read-only `/usr`, a private `/tmp`, and a program that is under `/usr` or one regular file bound read-only. It is killed with the attempt and with a killed supervisor. An address-reached server cannot be called yet.
- **Agent commands get no route, and answers are untrusted.** The prompt names the loaded tools and says that the tools and their answers are untrusted, grant no permission and may be refused. The agent has no authority to lose; verification, acceptance and publication are unchanged.

### Skills and tool connections, dashboard (D-058, FC-20.6)

The dashboard's skills and tool-connection sections read the registry from the controller's records and change it only through the registry intents. The rules are in the [guide](../guides/skills.md#skills-and-tools).

- **Signed-in only.** The two read routes, `capabilities/projects` and `tasks/<id>/capabilities` (and, since FC-31.3, `capabilities/deployment` and `work-projects/<id>/activity`), are served only to a signed-in dashboard. On the unauthenticated read-only listener they answer 404, and a POST answers 405, with no intent written.
- **Never sent to the browser:** a key's value or name (only whether a connection names one), a managed connection's program or arguments, a connection's address beyond its host (and port, if the address gives one), a package's file contents or paths, a skill's source reference, who probed a connection, and any task packet field other than the step's skills and connections.
- **Sent, and the exceptions:** the first 12 characters of a package's digest; the names a skill declares as tools and as programs (the Admin card shows them; the Work page response carries them, though its panel does not display them); the provenance kind of a skill; and the check sentences, which name a file or a line. Every text is cleaned (control characters removed, any address replaced, any secret-looking value redacted) and bounded, and the page sets it as plain text.
- **Actions are not authority.** A button is shown only where the session allows it. Each action is an intent judged again by the controller from the stored item, and a forged action from a reader without the right is refused.

### Skills and tool connections, running a skill's script (D-070, FC-23.1)

A skill's script runs only under an operator's approval, and only through the one door every worker command goes through (see the [guide](../guides/approve-a-script.md#what-an-approval-binds)). What keeps it bounded:

- **The approval is exact and grants nothing by itself.** It binds a script's digest, its package's digest and a short list of argument shapes, in the setting `skills.command_approvals`. A replaced package leaves it stale (kept, shown, never applied). It is applied only for a step the skill is allowed for, on the runtime whose command policy enforces it.
- **Approving is an operator's decision (D-086).** A person with an active operator or administrator account, signed in or on a device that can do more than read, may approve a script, and so may the workstation. A skill limited to a project also needs the edit level on that project, for approving and for revoking. Automation, the emergency administrator, a read-only device and a device that belongs to no account are refused. At the controller's own command line or control socket the operating-system account is the proof. Over the network each approval needs a fresh, single-use step-up proof, made from the account's password, its authenticator code, or both when it has both; an account with neither approves at the workstation. The proof is bound to the session or device token, the account, the purpose and the skill, lasts two minutes and is spent when presented. Revoking only narrows, so any operator may revoke over the network without a proof.
- **The command policy still decides.** The policy version and `ALLOWED_EXECUTABLES` are unchanged. A skill command is accepted only when the policy was built for an agent attempt with frozen approvals (the per-attempt construction is the only one given any; verification, the environment saga and every other controller-owned check build the policy with none) and the request is the script's path plus arguments that match one shape word for word. No shell text is ever accepted.
- **The controller runs its own copy.** Not the file in the working copy, which an agent can read and could try to edit: before each run the controller reads the script from the skill store (every digest checked), compares it with the digest frozen for the attempt, writes it to a private temporary file (mode 0400, a folder only the controller's user can enter) and binds that read-only inside the sandbox; the file is removed when the command ends. A mismatch or an unreadable store is a persisted denial, and nothing runs.
- **The sandbox is the ordinary one.** No network, every namespace separate, the working copy read-only, a private `/tmp`, the fixed environment; the interpreter runs isolated and without bytecode (`-I -B`). The module that reads the skill store for this is the controller's (`skill_assets`); the agent runtime's modules never import the store.
- **Evidence, not authority.** The script's output is untrusted evidence like any command output; a run grants nothing beyond the task's scope, and the worker's success is never acceptance.
- **Records.** The command's row keeps the kind, the executable and a digest of the executed argument list, and links the approval id and the skill in its reason. Settings audit rows carry ids, skill, script path, short digests and who approved, never an argument shape or script text.

### Automation authority is bounded by a confirmed plan template (D-059, FC-21.1)

An automation principal never confirms a plan. A job it submits (`job.submit`, in the next section) is admitted only inside a **plan template** that a person with the approve level on the project confirmed once (`plan_template.set`, human only, bound to a precondition digest). FC-21.1, described here, is the scope `job:submit`, the template ledger, the two intents and the admission check; none of these dispatches work, and `work.submit` stays a human decision.

- **A template is an authority grant, so it is not a setting.** It lives in an append-only ledger (`plan_templates`, `plan_template_events`, migration 062; rows cannot be updated or deleted), never in the settings document, so a settings export and import can never carry a confirmed grant.
- **The scope is for automation only.** A human token is refused `job:submit` at issue, re-issue and grant; it is in no preset; the workstation's own door does not hold it.
- **Re-judged at every admission, failing closed, with no cache.** The template must not be revoked, superseded or expired; the principal and target must match; the risk must be within the ceiling; the person who confirmed it must still hold approve on the project (every member of a group) with an active account; the group's members must be the confirmed set; and the principal must hold an active token with `job:submit` (checked at authentication, as for every token). Unknown or unreadable state is a refusal.
- **Revocation is immediate.** Revoking the template, or the principal's last `job:submit` token, makes the next admission refuse. A template confirmed at the workstation stays valid until it is revoked or expires.
- **The bounds are narrow by construction.** One repository or one group; the write paths are checked with the one scope matcher and only what is shown to be inside is admitted; the checks must be ones the sandbox can run; no template holds a secret.
- **Nobody confirms for themselves through automation.** An automation principal, the emergency administrator and a device that belongs to no account cannot confirm or revoke a template. A person's confirmation needs approve on every repository it covers.

### Jobs: the template admits, the controller confirms, a person approves changed work (D-060, FC-21.2)

An automation principal submits a job with `job.submit`. It never confirms a plan itself and never approves changed work.

- **Judged first, creates nothing when refused.** The plan template is judged in one write transaction before a job row or a request exists. The same judgment is made again when the work is about to be planned and again at the moment of confirmation, each time from the current state, with one snapshot for the token, account and level lookups (`PlanTemplates.judge` reads through the caller's connection).
- **The template replaces the asker's project access for a job request and never skips it.** Any refusal or error fails closed. A request without a readable job binding is refused, and no other request takes this path.
- **Automatic confirmation is narrow.** It runs under the plan lock and the controller's execution lock, requires the plan to belong to the job's principal and request, to be an ordinary plan (not a replacement, not for a new project), and to carry the digest that was judged, and checks every step against the template's paths, checks, task count and tier. Anything else leaves the plan READY for a person.
- **Authority is not widened.** Dispatch, the sandbox, SHADOW mode, publication, review policy and the human approval of changed work are unchanged: a task that needs a person's approval makes the job `NEEDS_HUMAN`, and the tasks of a high-risk plan a plan template confirmed are held until an administrator releases it.
- **Reads reveal nothing to outsiders.** The job's principal, a person who may read what the target covers and administrators read a job; everyone else, including another automation principal, gets the same `not_found` as for a job that does not exist. Status and result are derived from controller records; doubt is `UNKNOWN`.
- **Documents.** An automation principal may upload only while it holds `job:submit` and a template is in force; the uploader owns the document, a document with secret-scan findings is refused for a job, and the plan binds the documents' digests as for a person's request.

### The Agent Map reads and arranges; it changes no work (D-063, FC-22.2)

The Agent Map page draws a read model and remembers where a person put the nodes. It has no authority of its own.

- **Read only.** It calls the signed-in reads of FC-22.1 and FC-20.6 (the map, the step's skills and connections) and the person's own layout read; the controller judges every read again for the reader, and a task the reader may not read is a shape without a name (D-033). The page and the layout routes are not served on the unauthenticated loopback listener.
- **The one write is presentation.** `ui.layout.save` and `ui.layout.reset` change a row of `ui_layouts` and nothing else: no work, setting, permission, secret or policy. They are not the digest-bound human-only decisions because they grant nothing, but they are for people only (an automation credential is refused); they need the `read` scope and a principal that is not blocked, and a read-only sign-in may send them, with a body limit just large enough for a 64 KiB layout and no other intent let through.
- **The owner is derived, never named.** A layout belongs to the signed-in account (else the principal). No parameter names an owner, so one person cannot read or overwrite another's layout; a project the reader may not read is "not known", as for the map. A stale save is refused (409) before anything is written, so two windows cannot silently overwrite each other.
- **Bounded and validated.** At most 600 positions and 64 KiB of finite, bounded numbers for node ids in the map's id grammar, never a per-answer `hidden:` id. Every save and reset is audited through the intent pipeline.
- **The page builds nothing from markup.** It sets all text with `textContent`, has no inline handlers, no `innerHTML`, no new library or font, and follows only the two server-named link paths; the content security policy is unchanged and needs no `unsafe-inline` or `unsafe-eval`.

### The hub's read: counts only, with its own narrow scope (D-074, FC-26)

`GET /api/v1/activity` ([Activity API](../activity-api.md)) answers the version, the mode, the database's health, the three switches and **counts**, so a hub can watch the controller. It is the one route a
principal holding only the scope **`hub:read`** may read besides `/health`; every other route answers 403 in plain words and every write is refused before a body is read. The scope is for **automation
principals only** (a person's token is refused it), it is never part of the local operator's or a session's scopes, and a read-only restriction on a device removes it like any other scope. The answer holds **no
name, identifier, subject, address or text** of any task, request, project, account, machine or endpoint, and is the same for every reader, so the route needs no per-reader redaction. It is also served on
the unauthenticated loopback listener (counts only, loopback peers only). **No cross-origin headers** are ever sent and a preflight is not answered: a token held by a browser page is the weaker design, so a hub
fetches from its own server. The read is one transaction under the existing read deadline and takes the newest audit time by primary key.

### Directory grants: reading a directory outside the working copy, read-only (FC-32.2)

A work project's owner can let its agents **read** one or more directories on the controller's machine. This is the only way an agent is given files that are not part of the step's own working copy, so every rule
below fails closed: an unknown root, path, identity, runtime or sandbox program means the directory is not shared and the step is refused or the start stopped, never run without it.

- **Read-only, recursive, nothing else.** A grant has no mode and no depth. The directory and everything under it is mounted read-only at `/grants/1` to `/grants/8`, a name the controller chooses; nothing a person or an
  agent names is ever a mount destination. No read-write grant exists, because a writable mount would let an agent change the host outside write approval, scope checks, the diff, verification and review.
- **Roots live in the host's configuration only.** `directory_grant_roots` in `controller.json` (empty by default) lists the only places a directory may be granted from. It is read when the controller starts and cannot be
  set from the page, a settings import or an agent. Each root must be an absolute, plain path to an existing directory reached without a symbolic link, and may not be `/`, a system directory (`/usr`, `/etc`, `/proc`, `/sys`,
  `/dev`, `/boot`, `/run`, `/var`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/opt`) or inside one, the home folder or a parent of it, the controller root, the workspace root, or above or below those. Otherwise the controller
  refuses to start, with a message naming the key. **Choosing roots is the administrator's responsibility.** A hard link inside a root can expose a file from elsewhere on the same filesystem, and a root should hold only
  files that every project allowed to use it may read.
- **Who decides.** A member with the collaborator role, or an agent, may *ask*; nothing is shared by asking. Only the project's **owner, an administrator or the workstation** may allow a request or revoke a grant. The
  "delegable level" of a collaborator has no meaning for files, so a collaborator, a viewer, a person who is not a member, an automation principal and a blocked account are all refused. Allowing is the owner's answer to
  a `directory_access` decision, bound to a precondition digest (a stale digest is `412`), and the grant row and the decision's answer are one transaction.
- **No link is ever followed.** A path is checked, and later opened, one component at a time from `/` with `O_DIRECTORY | O_NOFOLLOW`. A link in any component (including the last, and including a root's own path), a `.` or `..`
  component, a path outside every root, a file, a duplicate, a path inside a directory already allowed, a ninth grant and an archived or deleted project are each refused in plain words and write nothing.
- **A check that happened earlier is not trusted at the mount.** The dispatcher checks every frozen grant again (ledger, roots, filesystem) before anything is claimed and records the device and inode it saw. The detached
  supervisor, immediately before it starts the sandbox, opens each directory itself by the same walk, compares the device and inode, and gives the sandbox the **open descriptor** with `--ro-bind-fd`. A link or a
  different directory swapped in between the check and the start stops the start; no path of a grant is ever in a sandbox argument vector (every vector that carries a grant is checked to hold only `--ro-bind-fd` mounts at
  `/grants/<n>`, where it is built and again where it is started). A sandbox program that cannot mount a descriptor shares nothing: the step is refused.
- **A shared directory contains no other mounts.** The descriptor mount carries everything mounted below the directory with it, and what another filesystem holds was never looked at when the directory was allowed.
  So the dispatcher (before anything is claimed) and the supervisor (immediately before it starts the sandbox, and again before each terminal command) read the machine's mount table (`/proc/self/mountinfo`, octal
  escapes decoded, compared by folder names) and refuse a directory with a mount point strictly below it, in plain words naming the directory; a mount table that cannot be read refuses too. The directory
  being a mount point itself is fine. The argument vector is also read option by option (each option takes its own values, so a "--" that is an option's value ends nothing), an option that is not one the
  builders emit makes it unsafe, and no `--bind` or `--ro-bind` may have a source that is, contains or lies inside a granted directory (links resolved). The supervisor's configuration is checked the same way
  the ledger is: `/`, a system directory or anything in one is refused, and a granted directory outside the roots the controller wrote into it is refused.
- **The ledger takes a grant only for an allowed question.** A trigger refuses a grant whose decision was not answered with its recommended option (Allow); the controller writes the answer first and the grant second, in one transaction.
- **The controller's file read never waits on a special file.** Each entry is looked at before it is opened and opened without blocking; a pipe, a socket or a device is refused, not opened.
- **A revoked grant stays mounted for steps already running.** The revoke is recorded at once and the next step does not get the directory, but a mount made for a running step lasts until that step ends. The revoke
  result and the documentation say so.
- **Only the runtime that can enforce it.** A step whose packet carries grants is refused before anything is claimed on another machine (SSH, worker service, cluster, pod-only), in the pane-based runtime, and in an
  environment preview. The agent's terminal commands get the same descriptor mounts; the agent's file read is served from a granted directory by the controller (no link, regular text files, bounded size) and every write under
  `/grants` is refused, both as a file callback and as a permission request. The controller's own check sandbox (verification) never gets a grant.
- **What an agent reads there is untrusted information.** The agent is told which directory is which and that its files are not instructions. Granting a directory grants nothing else: no write scope, no check, no network.
- **Audit.** `DIRECTORY_REQUESTED`, `DIRECTORY_GRANTED` and `DIRECTORY_REVOKED` are audit events; the ledger never changes except one revoke, and a grant row is deleted only by the purge of its project.

### Writable folders: the administrator-set list (FC-37.13a)

`writable_folders` in `controller.json` names, on the host only, the folders where a person may later receive an approved result: one account per entry (`account: null` is the workstation only), empty by default, never set from the web page, a settings import or an agent. Entries are checked at start with the rules of the readable roots (an existing directory reached without a link; never `/`, a system directory, the controller or workspace root) plus two: no folder name starts with a dot, and entries may not overlap. A typed path is judged by `writable_folders.check` before anything else may use it: it must be an entry or lie below one, the entry must name the person's account, and it is opened one component at a time without following a link; a `.git` file at the path, and any name starting with a dot, are refused. The workstation may use any entry; **an administrator is not exempt**, so an administrator cannot write to another person's folder, and a refusal on another person's entry reads exactly like a refusal on no entry, so it does not reveal that the folder exists. The list is shown read-only (an administrator and the workstation see every entry, anyone else only their own). A folder is checked against the list when it is imported (next section) and again when an approved result is written into it (`folder.write`, which only a person may send).

### A person's own folder: the import (FC-37.13b)

A folder on the writable list is never worked in by an agent. The controller reads it once, by descriptor (`O_NOFOLLOW` at every step, files opened non-blocking and checked to be regular), builds one commit from the bytes with plumbing and no filters, and keeps it in a repository of its own, `local/folder-<16 hex>`, tied to the folder, its device and inode and its one account by a binding row that is never changed. Links, special files, names that often hold secrets (a help, not a proof) and any subfolder with a `.git` are left out and listed; over 20,000 files or 512 MiB the import is refused. A folder swapped for another is noticed and refused, and a typed path below a repository is refused. That repository cannot be shared, given another owner or put in a group (it is recognized by its name, even before the folder is bound), so a second account never sees it. Nothing is written to the folder.

### Token storage and secrets

Tokens are stored as SHA-256 hashes only. The plaintext token is shown once to the operator at issue time; ForgeCommand never stores or logs it. Every token record includes an opaque token ID (16 hex characters), the principal that holds it (human or automation), the allowed scopes, issue time, expiry, the actor who issued it, and a list of lifecycle events (ISSUED, REVOKED). No token secret, no authorization header value, and no credential appears in logs, JSON output, or audit records. When revoked, the revocation event records the reason.

### Plain HTTP caveat

The authenticated listener speaks plain HTTP. On a network that is not encrypted (a plain LAN without isolation), the token crosses the network in clear text. Protect the token and the network:

- Use an encrypted network: WireGuard, NetBird, OpenVPN, or equivalent VPN tunnels all peers so traffic is encrypted end-to-end.
- Use TLS at the gateway: the proxy that sits in front of the listener can terminate TLS for clients, so traffic to the gateway is encrypted. Inside the gateway-to-controller hop, the proxy and controller are on the same host or a trusted internal network.
- Rotate tokens: issue tokens with a short expiry (for example, 1 day or 30 days) and revoke them when they are no longer needed. Each operator or automation principal should have its own token.

Do not expose the listener to untrusted networks or the public internet. Treat the token as a secret: store it in a password manager, not in code or configuration files.

## Secrets

Secret values belong in host-side credential stores or service-specific protected files. Do not put them in repository configuration, task briefs, SQLite, prompts, evidence previews, Fleet manifests, logs, or documentation. Configuration may contain a credential profile name, never the credential value. The API keys of hosted APIs are the same rule made specific: a connection names a stored key, and the key's value is read fresh from its source (see *Stored API keys for hosted APIs* above).

## Controller changes

The running controller cannot deploy itself. Controller changes require an isolated candidate, deterministic tests, failure testing, SHADOW simulation, independent high-reasoning review, human approval, and a controlled restart. Force-push, destructive history changes, credential modification, approval bypass, and destructive garbage collection remain forbidden.

Unknown identity, policy, risk, runtime, result, process, configuration, or remote state always fails closed.

### The hold is a controller dispatch control; only people release it (D-064, FC-22.3)

The Agent Map's actions send existing intents plus three new ones. They add no authority that a person did not already have; they add three controls and one binding.

- **The hold is the controller's, not a worker's.** No agent can be paused, so a hold stops *new* attempts. The controller refuses to create one for a held task, in its own dispatch funnel (the scheduling passes, a direct
  dispatch, the reuse of a prepared attempt, remote dispatch) and again inside the write transaction that creates the attempt. A worker, model or terminal cannot start, hold or release a task, and nothing a worker says
  changes a hold. The hold is a row of the append-only ledger `task_hold_events` (the database refuses to change or delete it). It is independent of, and does not weaken, the emergency stop, pause and drain.
- **Only people release.** `task.release_hold` is human-only with a precondition digest: an automation principal is refused even if it holds the stop scope or set the hold. A principal that may cancel a task may also hold it
  (holding only makes the system safer), and an `INTERRUPT` hold uses the existing interruption, which keeps the partial work.
- **Commands are bound to the execution instance.** `task.cancel`, `task.hold`, `task.retry_with_directions` and `request.direction` may name the attempt they were aimed at. The controller refuses a command for an attempt
  that is not current, in the pipeline and again **inside the executor's own transaction**, not only through the digest, so an attempt that started between the click and the action is never acted on by mistake. Unknown
  state fails closed.
- **Stopping a set needs the level on every member.** `changeset.stop` is human-only and bound to the list of steps shown. It needs the edit level on every repository of the set as planned (a group grants nothing, and asking
  for the work adds nothing), reports a step it could not stop instead of failing silently, and keeps all partial work (the same cancellation as a single `task.cancel`).
- **The page cannot widen any of this.** It offers an action only when the session lists the intent and the node's records fit it, sets all text with `textContent`, builds nothing from markup, has no inline handler, and adds
  no new library or content-security-policy relaxation. The controller decides everything again when the request arrives.
