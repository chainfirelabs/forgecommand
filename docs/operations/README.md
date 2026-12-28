# Operations runbook

This runbook is the concise command reference for the installed Workstation release. New users should begin with the [install guide](../guides/install.md).

## The command

Installation puts `~/.local/bin/forgecommand` on the path and the service `forgecommand-workstation.service` under the user systemd manager. The command finds its controller (`~/.local/state/forgecommand`) on its own; routine commands need no `--root` and no shell function. To use another controller, pass `--root PATH` or set `FORGECOMMAND_ROOT`.

| Item | Path |
|---|---|
| Command | `~/.local/bin/forgecommand` |
| Controller data | `~/.local/state/forgecommand` |
| Setup state | `~/.local/state/forgecommand-setup` |
| Releases | `~/.local/share/forgecommand/<release>` |
| Service | `forgecommand-workstation.service` |
| Model servers | The names you chose in the setup wizard (default `model-server-1`). You run each one yourself; ForgeCommand only connects to it. `forgecommand setup endpoint list` shows them. |

Certificates (the machine authority, the listener, model-host and pinned certificates): see [certificates](certificates.md) to list, renew or replace them.

## Command output and the CLI log

Every command answers in plain English: each value is labeled in words, times are in UTC, yes/no replaces true/false, long digests are shortened to 12 characters, and long lists show the first few entries and say how many more there are. When something needs you, the output ends with a **What to do next:** section that lists each action with the exact command. When nothing is needed, `status`, `doctor`, `fleet list`, `fleet status`, and `upgrade plan` say "Nothing needs your attention."

The full, exact result of every command is also written as one JSON line to a private log, `<controller root>/.runtime/logs/cli/cli-YYYYMMDD.jsonl` (directories 0700, files 0600, secrets redacted, files over 10 MiB roll to a new file, files older than 14 days are removed). When a command fails, or its words are shortened, the last line of the output names the log file, with a path relative to the controller root. If the log cannot be written (for example the controller root has no `.runtime` directory yet), the command still succeeds or fails exactly as before and the output says `(Result not logged: ...)`.

For scripts, ask for the JSON itself with `--json` (before or after the command) or `FORGECOMMAND_OUTPUT=json`. Exit codes are the same in both modes. Commands whose output is a file you feed back to another command (`fleet draft`, `setup inspect`, `setup plan`, `objective planning-bundle`, `objective review-bundle`) still print JSON when their output is redirected to a file or pipe, and print words only on a terminal.

## Safe standby and readiness

The normal idle state is SHADOW mode, paused, workers drained, and zero active workers.

A **Fleet** is a named list of model endpoints and roles (for example `example-fleet`). The **Active Fleet** is the one you have explicitly activated. A **fresh qualification** is recent, exact evidence that one of its capabilities matches the intended model, harness, configuration, hardware profile, role, and capacity. Do not resume workers or dispatch work until the intended capability is freshly qualified and its Fleet is active. Fleet and qualification commands default to the active Fleet.

```bash
systemctl --user status forgecommand-workstation.service --no-pager
forgecommand status
forgecommand doctor
forgecommand blockers
forgecommand workers list
forgecommand fleet list
forgecommand fleet status
forgecommand capabilities
```

The running controller re-checks capability and model-server health every minute, so `forgecommand capabilities` shows current results. `forgecommand capabilities --refresh` checks by hand and only runs while the service is stopped; beside a running controller it is refused (nothing is changed).

The service may be active while scheduling is paused. A `doctor` result of `DEGRADED` can therefore be expected; inspect the individual checks before treating it as a fault.

The compatibility health endpoint is `http://127.0.0.1:8765/health`. The read-only dashboard is `http://127.0.0.1:8765/`: it opens the Status page at `/` and `/dashboard` (the Work page needs a sign-in, so `/work` there says so and does not load projects), and the versioned read-only API is under `/api/v1`. The service refuses non-loopback binding.

## Authenticated listener and access tokens

The authenticated listener is optional and disabled by default. When enabled, it provides token-authenticated access to the dashboard and API from another machine on a private network. Every request requires a bearer token. See [Reach the dashboard from another machine](../guides/setup-wizard.md#turn-the-listener-on-without-the-wizard) for setup.

The `doctor api.listener` check reports the listener status:

- `HEALTHY enabled`: the listener is running at the given address and port, with the listed allowed origins. One or more tokens with the `read` scope are active, and the first expires at the stated time.
- `HEALTHY disabled`: the listener is not enabled; this is the normal default state.
- `DEGRADED enabled without active tokens`: the listener is running but no token carries the `read` scope and no account has a password or setup code and no sign-in provider is set, so every request is refused. (When people can sign in with a password or a provider, the check is healthy and says so.) Issue a token: `forgecommand token issue --principal NAME --kind human --scope read --expires-in 30d`.

Token commands show no secrets:

- `forgecommand token list`: shows all tokens, their principal and kind, allowed scopes, status (ACTIVE, EXPIRED, REVOKED), and who issued them. Full list in the JSON log.
- `forgecommand token revoke TOKEN_ID --reason TEXT`: records the revocation immediately; the token stops working on the next request.

The issued token is shown once in plain text when you run `token issue`. Copy it immediately; it cannot be recovered. The plain-text output tells you how to paste it into the dashboard or use it with `curl`.

## Accounts and sharing (Stage 17a.1)

Accounts turn device tokens into people. Until the first account exists every device is the single operator's (D-032).
At an install window, as the operating-system user that owns the controller:

```bash
forgecommand account create Alex --role admin
forgecommand account attach reader-phone --account Alex
forgecommand account attach reader-laptop --account Alex
forgecommand account attach reader-workstation --account Alex
forgecommand account list
```

Creating the first account switches person-based access on, so attach the existing devices in the same window; each
command shows what will change and asks `y/N`. `forgecommand share grant|revoke|list|owner` shares projects. Nothing is
rewritten (past requests become the account's through the attachment), the schema moves from 45 to 46 with the usual
backed-up upgrade, and a rollback is the pre-upgrade backup: accounts, attachments and grants are ordinary rows in the
controller database. See [Accounts](../guides/admin-page.md#accounts)
for the rules and [Create accounts for people](../guides/administer-from-the-cli.md#create-accounts-for-people) and [Control who can see a project](../guides/admin-page.md#control-who-can-see-a-project).

## The admin page and the emergency administrator (Stage 17a.2)

The Admin page needs no setup beyond accounts: an administrator's full device sees an **Admin** tab, starts a session and
works from there (see [Devices and access tokens](../guides/admin-page.md#devices-and-access-tokens)).
Schema 47 (migration `047_admin_and_emergency.sql`) adds three small tables (the emergency administrator's hashed passphrase,
device restrictions and account removals) with the usual backed-up upgrade and rollback; nothing existing is rewritten.

At the install window, once, as the operating-system user that owns the controller:

```bash
forgecommand admin emergency init
```

It shows what it will do, asks `y/N`, then prints the passphrase once as text and a QR code. Have the operator store it
offline before the window ends; ForgeCommand keeps only a hash and cannot show it again. Afterward:

```bash
forgecommand admin emergency status
forgecommand admin emergency rotate
forgecommand admin emergency acknowledge
```

`status` says whether it is set up, whether its passphrase is spent, when it was last used and whether that use waits for
acknowledgment (read-only). **Rotate it after every use**: a used passphrase is spent, and the next emergency sign-in is
refused until `rotate` sets a new one (shown once). An open emergency session carries on after the use until it ends (15 idle minutes, 60 at most),
but replacing the passphrase ends it at its very next request, whichever process replaced it.
Every use writes `EMERGENCY_ADMIN_USED`, shows a red notice on Status to everyone and waits for `acknowledge` (or the button
on the Admin page from an administrator's own account; the emergency session itself cannot acknowledge its use); do not acknowledge a use you cannot explain:
rotate first (that ends the session), restart the controller if in doubt, and read the sign-in activity.

The emergency administrator is used only in a browser on the workstation, at `http://127.0.0.1:8765/admin`. The gateway
never forwards to that listener, and it refuses a forwarded request even from the local machine. To check the path after an
install, open that address on the workstation and confirm the page asks for the emergency passphrase (do not sign in unless
you mean to spend it). Recovery from a lost admin device needs no database edits: sign in as the emergency administrator, issue
a new full token for an administrator's device (the page shows it once, as text and a QR code), rotate the passphrase, and
acknowledge the use.

`forgecommand token issue` now also prints a QR code of the new token (`--no-qr` leaves it out). Give `--origin
https://your-dashboard-address` and the code holds a sign-in link a phone camera opens directly.

## Password sign-in: setup codes, resets and the key file (Stage 17a.4)

Schema 49 (migration `049_password_sign_in.sql`) adds four small tables (password hashes, setup codes, authenticator records and
sign-in sessions) with the usual backed-up upgrade and rollback; nothing existing is rewritten and nobody gets a password until an
administrator issues a setup code.

Give a person their first password, or a new one after a reset, from the workstation (the Admin page does the same):

```bash
forgecommand account setup-code Alex
forgecommand account reset-password Alex
forgecommand account reset-password Alex --clear-authenticator
forgecommand account sessions Alex
forgecommand account end-sessions Alex
```

`setup-code` shows the code once and works for 24 hours; `reset-password` makes the old password stop at once, ends every sign-in of the account and shows a new
code (with `--clear-authenticator` it also clears a lost authenticator); `sessions` is read-only and lists device, address and times of the person's sign-ins; `end-sessions` ends them all.
Each of the others shows what will change and asks `y/N` (`--yes` for scripts; `--origin https://your-dashboard-address` puts a sign-in link in the QR
code, by default the address the listener was started for; `--no-qr` leaves the picture out). The JSON log holds the code under a redacted key. Sign-ins and refusals
(`method: password` or `password+authenticator`) are in Sign-in activity.

**Backup, restore and the key file.** Authenticator seeds are encrypted with a controller key kept in `credential-key` in the controller's
state directory (created the first time anyone turns an authenticator on; mode 0600). Like the backup authentication key it is **not**
part of a backup of the database. To keep authenticator codes working after a restore or on a new host, copy `credential-key` from the
state directory of the original controller to the same place (mode 0600, owned by the controller's user) as part of the same careful
copy of the state directory. Without it, passwords still work, but an account with an authenticator is refused at sign-in with a plain
message; the remedy is `forgecommand account reset-password NAME --clear-authenticator` (the person then sets the authenticator up again on the
Account page). A damaged or replaced key file fails closed in the same way and never lets a code through.

**Gateway.** The gateway forwards POST only for `/api/v1/intents`; password sign-in needs POST on exactly `/api/v1/sign-in` and
`/api/v1/sign-out` as well; confirm that GET reaches `/sign-in`, `/account`, `/assets/sign-in.js` and `/assets/account.js`, which are pages and scripts like the others.
This is deployment work, listed in the window notes; the controller needs no other change.


## Sign-in with an identity provider (Stage 17a.5, optional)

Nothing changes on an installation that does not use it: the provider setting is off, the sign-in page shows no button, and the new
tables are empty. To use one (any time; it does not interrupt work):

1. **At the provider**, register a confidential client for the authorization code flow with PKCE, with the return address
   `<dashboard address>/sign-in` (`forgecommand sign-in oidc show` prints it once the dashboard address is allowed: started with `--api-allow-origin`, or added on the Admin page Settings card **Dashboard addresses behind a proxy**; with several dashboard
   addresses, register each), and have the provider put a groups claim in the ID token (or its userinfo answer).
2. **Give the controller the client secret** outside the database, in one of two places only: a **file directly inside `<state directory>/oidc/`** (`sign-in oidc show` prints
   it; `configure` creates the directory with mode 700; the file is mode 600 and owned by the controller's user), or a **systemd credential named `forgecommand-oidc...`**
   (`LoadCredential=forgecommand-oidc-secret:/path` in the service, then `--secret systemd:forgecommand-oidc-secret`). Any other file is refused, so a setting can never point the
   controller at an SSH key or the `credential-key`. Rotate it by replacing the file or credential and the secret at the provider; the controller reads it fresh
   at each use. A private certificate authority is given with `--ca-file` (a file in the same directory, or under a system certificate directory).
3. **Configure and test** with `forgecommand sign-in oidc configure ...` (see the user guide); it tests before it saves, **through the running controller's control
   socket** (`serve --control-socket`; the path is recorded in `control-socket.json` in the state directory) so a systemd credential can be read. Without a running controller a `file:` secret is
   tested from the command line and a `systemd:` one is refused. `forgecommand sign-in oidc test` repeats the check at any time (for example after rotating the secret). Create the first administrator
   account first (`forgecommand account create Alex --role admin`), and check that someone in an allowed group can sign in before relying on it. The provider's address, client id, secret source and CA file
   are changed only this way; the Admin page changes the button, groups, scopes and extra hosts.
4. **Gateway.** No new route is needed: the sign-in page asks `GET /api/v1/sign-in/oidc/start` (a read route the gateway already
   forwards; it must pass the headers `X-ForgeCommand-Sign-In-Binding` and `X-ForgeCommand-Dashboard` unchanged, which nginx does by default) and posts to the existing `POST /api/v1/sign-in`.
   The provider must be reachable from the controller's machine over HTTPS (the controller makes the calls, not the browser); the person's browser must reach the provider as well.
   **The gateway's access log must not record query strings**: the provider returns the browser to `/sign-in?code=...&state=...`. Log `$uri` (the path), never `$request`, `$request_uri`, `$args`,
   `$query_string` or `$http_referer`; nginx's error log can also quote the request line when an upstream error is logged, so keep `error_log` at `crit` or restrict who can read it. The controller itself never logs a query string.

A provider that stops working never blocks anyone else: password and token sign-in and the emergency administrator are unaffected, and
sign-ins already made keep working until they end (at most 12 hours). To stop provider sign-in at once, `forgecommand sign-in oidc disable` (it ends the
provider sign-ins; a sweep finishes that if the controller stopped in between, and also ends sign-ins of people linked to another issuer than the current one). Pending sign-ins (at most ten minutes old) are in the
database but are not secrets that survive a sign-in; the client secret is never in a backup, and the `oidc` directory is part of the state directory (copy it with the state directory on a restore).
Troubleshooting is in the Sign-in activity on the Admin page, which gives each refusal a reason, and in the controller log, which names the failing host or file (never a secret).

**A provider shared with other local products (FC-26).** The whole procedure for a provider on the local network, with a private certificate authority, offline use, group mapping and troubleshooting, is
the [identity provider guide](../guides/identity-provider.md). Operationally: the certificate authority file is read once, through its checks, and that authority alone is trusted; the provider's host is looked up once
per request and the controller connects only to the addresses it checked (link-local, unspecified, multicast and reserved addresses are refused; loopback and private ranges are allowed); IPv6 addresses are
accepted in brackets; and `forgecommand doctor` has a read-only `sign_in.oidc` check (the issuer's host, whether the CA file passes its checks, and the last provider sign-in; it does not contact the provider).

**The hub's read (FC-26).** A hub on the network reads the counts-only `GET /api/v1/activity` with a token that holds only `hub:read`: `forgecommand token issue --principal example-hub --kind automation --preset hub-read --expires-in 90d`.
That token can read that route and `/health` and nothing else. The route is also served, without a token, on the read-only loopback listener. See the [Activity API](../activity-api.md).

**`cloud.new_projects_default`** (`local` by default) only decides whether the request form's cloud choice is pre-selected for a new project;
`forgecommand settings set cloud.new_projects_default cloud` changes it. It is an installation's own choice, never a product default: an installation whose operator wants
the choice pre-selected sets it to `cloud` once, and an upgrade never sets it.

## Cloud settings and repository cloud access (Stage 17a.3)

Schema 48 (migration `048_settings_and_cloud_access.sql`) adds two append-only tables: the controller's versioned settings and the
repository cloud access ledger. The upgrade is the usual backed-up one, rewrites nothing, and **cloud connections stay off**: no
setting is inferred from the existing configuration, and no repository is granted. A rollback is the pre-upgrade backup.

The settings are the controller's own stored state; the commands run at the workstation as the operating-system user that owns the
controller and never go through the network:

```bash
forgecommand settings show
forgecommand settings history
forgecommand settings set cloud.connections on
forgecommand settings set cloud.air_gapped_lock true
forgecommand settings export settings.json
forgecommand settings import settings.json
forgecommand repo cloud list
forgecommand repo cloud grant example/project
forgecommand repo cloud revoke example/project
```

Each change shows *before → after*, asks `y/N` (`--yes` for scripts) and is audited (`CLOUD_SETTINGS_CHANGED`). `settings export FILE`
writes the current version and its values as JSON (a file that already exists is never overwritten; there is no secret in it). `settings import FILE`
shows the differences and asks, and refuses a file based on a version that is no longer current: export again, edit the new file, import
that. Removing the air-gapped lock is possible only here or through the emergency administrator, never from an admin device. If `settings show` reports that the stored
settings cannot be read, cloud stays off and changes are refused until the controller database is restored from a backup
(`forgecommand backup verify`, then `forgecommand restore`).

**Size and history.** `settings import` reads a file of at most 1 MiB (1,048,576 bytes); a larger file is refused before it is read, and nothing is changed. An export at the 256 KiB document limit is about 361 KB. `settings history` lists version metadata only (version, time, actor, reason, a shortened digest, the change summary and the state), never a full document; to read a full document, use `forgecommand settings export FILE`, which writes the current version.

**Security-assessment connections (FC-27.1).** `forgecommand assessments list|inspect|add|edit|enable|disable|remove|probe` registers the connections the controller may use to call a security-assessment service, and `assessments probe` checks one (read-only: the service's targets and scanners, never a run). Setting one up (the service's key and scopes, the stored key bound to the host, targets and profiles), the outcome codes and troubleshooting are in the [security assessments guide](../guides/security-assessments.md). Operationally: the setting `security.assessment_connections` is carried by `settings export` and `settings import` (no key value in it), a cloud address needs `https` and the cloud decision, read before every request, link-local and similar addresses are never contacted, and every command is an administrator's and a plan-and-confirm change. Upgrade, rollback and backup are in [upgrades, backups and rollback](../guides/install.md#upgrade-later).

**Assessment steps (FC-27.2).** A plan you confirm may name security assessments for a step; once the step's change is verified the controller runs them and keeps the evidence. In operation: the phase `run_assessments` of the controller's cycle comes before `integrate_ready` and sends nothing while the controller is paused or emergency-stopped; `forgecommand assessments runs` lists the steps and where each stands; `assessments retry` and `assessments waive` are a person's decisions about a step that ended without a result; a policy profile's `assessment_gate` (off by default) can hold a change out of integration until its assessments finish. After a restart the controller settles interrupted steps from the database (a request written down but not confirmed is sent again with the same key; a submitted run is read again; anything it cannot resume ends in plain words), and `forgecommand recover` reports that as `assessments_settled`. The report files are in the `assessment-evidence` folder of the runtime directory and are not in the database backup. Migration 067, the new setting `assessment_run_timeout_seconds` (changed with `forgecommand setup setting assessment_run_timeout_seconds --set SECONDS` or on the Admin **Settings** card) and the rollback are in [upgrades, backups and rollback](../guides/install.md#upgrade-later); the feature is in the [guide](../guides/security-assessments.md#assessment-steps-in-plans).

**The skill and tool-server registry is carried by the export.** `settings export` and `settings import` carry the two registry sections, `skills.registry` (skills) and `mcp.connections` (tool-server connections), as they carry the other settings. The file holds no secret value. **The package files are not in the export, but a backup made by this release holds `<runtime>/skills/`;** for an older backup, copy that folder by hand, as described in [the backup scope](../product/backup-recovery.md) and [upgrades, backups and rollback](../guides/install.md#upgrade-later). Without that folder, a restored skill's package is missing, its check fails, and `skill inspect` cannot show its files. The skill and `mcp` commands have no `--yes`: use `--plan` and `--confirm DIGEST`, as described in [the guide](../guides/skills.md#register-skills-and-tool-connections).

**Qualification scripts you run yourself are not governed by the lock.** A script that calls an agent command-line tool directly, in a throwaway controller of its own, is not stopped by the installed controller's cloud settings or its air-gapped lock. Do not run them on a locked (air-gapped)
installation, or for a repository you have not granted cloud access: they send data to the tool exactly as a granted repository would.

**At the install window**, once, after the upgrade: turn cloud connections on only where the operator decides to
(`forgecommand settings set cloud.connections on`), then offer to grant each registered repository one by one, answering `y` or `N` for each
(`forgecommand repo cloud grant example/project`), and finish with `forgecommand settings show` and `forgecommand repo cloud list`. Until a repository is granted, planning and
review for it run locally, or wait for a person.

## Model connections, job lists and approval advice (Stage 17b.1)

Schema 52 (migration `052_jobs_and_fallback_lists.sql`) raises the size limit of one settings document (the model connections and job lists live in it), and adds `job_qualifications`,
`approval_advice` and `job_route_evidence` (all append-only). The upgrade is the usual backed-up one and rewrites no history; **a fresh install and an upgrade end with no model connection
and no job entry**, nothing is inferred from the old configuration, and the optional pane-based runtime is off. A rollback is the pre-upgrade backup.

What changes for the operator after the upgrade: nothing plans, reviews or answers until a model is assigned to the job. At the install window, once:

1. Add the connections (the program of an agent command-line tool is set here and only here):

```bash
forgecommand models list
forgecommand models add local-one --kind local-model --endpoint your-endpoint-id
forgecommand models add tool-one --kind codex-cli --model example-model --executable /full/path/to/program
forgecommand models test tool-one
```

To change a connection later, use `forgecommand models edit ID` with the options that changed (the same options as `models add`, except `--kind`; each change is shown and asked y/N); `forgecommand models remove ID` removes one that no job list uses. A connection whose model, effort or program changes must be qualified again.

2. Qualify them. A local model holds a job by the Fleet: declare the role (`planner`, `reviewer`, `approval_recommender`, `answer`) when you add the model server, with `forgecommand setup endpoint add ENDPOINT_ID ... --role planner` (repeat `--role` for more; plan first, then `--confirm` with the digest), create the new Fleet and run
   `forgecommand qualification run` (suite version 5). To change the roles of a model server that is already set up, run `forgecommand setup endpoint roles ENDPOINT_ID --role ROLE ... --plan` (the complete new set), then again with `--confirm DIGEST`; the active Fleet keeps its roles until a new Fleet version is qualified. To let a local model read pictures, its endpoint needs picture input switched on (`accepts_images`, and `max_pictures`, 1 to 4, default 1) and the role `vision`. No command sets these today: `setup endpoint add` offers no picture option and its `--role` accepts only `planner`, `reviewer`, `approval_recommender` and `answer`. Then draft the next Fleet version and qualify it: the picture case shows it a generated picture and the controller judges the answer; until it passes the model is routed text-only. An agent command-line tool is qualified while cloud connections are on and the air-gapped lock is off:

```bash
forgecommand jobs qualify tool-one planner
forgecommand jobs qualify tool-one reviewer
forgecommand jobs qualify tool-one approval_recommender
```

`forgecommand jobs qualify CONNECTION JOB [JOB ...]` takes several jobs, or `--all-needed` for every job whose list holds the connection and where it is not usable or is
about to expire (give jobs or `--all-needed`, not both). The plan lists every job and is confirmed once (`--yes` for scripts); the jobs run one after another, each outcome is
printed as it finishes, one failure does not stop the others, and the exit status is 0 only when every requested job qualified. An unknown job is refused before anything runs.
The command line is its own process and cannot see a qualification the Status page is running; do not qualify the same connection from both at once.
The one-job form is unchanged:

```bash
forgecommand jobs qualify tool-one planner reviewer approval_recommender
forgecommand jobs qualify tool-one --all-needed --yes
```

When an agent command-line tool fails a question (a planning request, a steering question and so on), the route evidence and the words on the card say why in a fixed
category with the tool's exit status and what to do: `SIGNED_OUT` (sign in to the tool again as the controller's account), `MODEL_UNKNOWN` (check the connection's model name),
`NETWORK` (a service problem that may pass on its own; try again), `RATE_LIMITED`, `REJECTED_FORMAT`, `REJECTED_SETTINGS`, `TIMED_OUT`, `NOT_STARTED`, or `EXITED` (the tool gave no reason
the controller shows; run it once by hand as the controller's account to see why). The route evidence keeps `failure_category` and `exit_status` beside the words. What the tool itself printed is
never kept or shown, because it can hold private text or secrets.

3. Assign the lists (an operator can also do this on the Status page):

```bash
forgecommand jobs assign planner tool-one,local-one
forgecommand jobs assign reviewer tool-one
forgecommand jobs assign approval_recommender tool-one
forgecommand jobs assign answerer local-one
forgecommand jobs show
```

4. Give an older device token the new scope so its person can use the Status page's panel: `forgecommand token grant TOKEN_ID --scope jobs:assign`. New `dashboard-actions` tokens carry it.

A qualification of an agent command-line tool lasts 30 days and is bound to its model, effort and reported version; Status warns 7 days ahead, and a changed identity makes the entry stale until it is
qualified again. After an upgrade of the tool itself, requalify it. `forgecommand jobs show` and the Status page's job items say which entry is in use and what to do when none can be used.

**The older pane-based runtime** is a legacy option. It is off, and a new install does not need it, so there is no setting step for it. While it is off nothing is constructed or called, `forgecommand status` and the doctor do not mention it, a worker that lived in a pane is shown as missing in recovery, and `omp_execution.transport` set to the pane transport is refused with a plain message.

**The qualification scripts** under `scripts/` build a throwaway controller whose job lists name the tool under qualification and treat it as qualified for that run only; they are not governed by the
installed controller's cloud settings (see the cloud section above).

## Hosted APIs, stored keys and rotation (Stage 17b.2)

Schema 53 (migration `053_hosted_apis_and_stored_keys.sql`) adds `api_keys`, `api_key_versions` and `api_key_entry_attempts`, and two nullable columns on `job_route_evidence` (the key name and version a hosted
route used). The upgrade is the usual backed-up one and rewrites no history. **A fresh install and an upgrade end with no stored key, no hosted connection, no key store, and `keys.admin_entry` off.** A rollback is
the pre-upgrade backup. A backup lists the stored keys' names in `excluded_secret_refs`; a restore on another machine cannot decrypt the encrypted keys (the controller key file is never in a backup), and Status then
says in plain words that each must be entered again there (`forgecommand secrets rotate NAME`); a systemd credential and the key store login must be present on the new machine as well.

**1. Add a key.** A key is named, bound to the hosts it may be sent to, and kept in one of three places. The value is typed with hidden input (or piped in for automation), never an argument:

```bash
forgecommand secrets add hosted-one --source encrypted --host api.example.test
forgecommand secrets add hosted-two --source systemd --host api.example.test --expires 2027-01-31
forgecommand secrets add hosted-three --source openbao --mount secret --path forgecommand/hosted-three --field value --host api.example.test
forgecommand secrets list
```

- `encrypted`: the value is stored as ciphertext in the controller database under the controller key. For automation: `printf '%s' "$VALUE" | forgecommand secrets add hosted-one --source encrypted --host api.example.test --yes`.
- `systemd`: give the controller's service the credential, then add the key; only the running controller can read it, so these commands go through its control socket (start the controller with `--control-socket`).
  In the unit file: `LoadCredential=forgecommand-key-hosted-two:/etc/forgecommand/credentials/hosted-two` (the name is always `forgecommand-key-` and the key's name). Restart the service after changing it.
- `openbao`: the secret is a KV version 2 secret in an OpenBao/Vault-compatible key store (mount, path, field). `--enter-value` types the value and writes it to the store; without it the controller reads what is there.

**2. Set up the key store (only for `openbao` keys).** The controller logs in with AppRole. On the key store:

```bash
bao auth enable approle
bao policy write forgecommand forgecommand-policy.hcl
bao write auth/approle/role/forgecommand token_policies=forgecommand token_ttl=1h token_max_ttl=24h
bao read auth/approle/role/forgecommand/role-id
bao write -f auth/approle/role/forgecommand/secret-id
```

The policy file grants `read` on `secret/data/forgecommand/*` and `secret/metadata/forgecommand/*` (add `create` and `update` on the data path only if the controller may write a rotated value; otherwise a person puts the
new value in the store and the controller reads and proves it). Put the role ID and the secret ID in the controller as two stored keys bound to the key store's host (a systemd credential or an encrypted key), then
point the controller at the store:

```bash
forgecommand secrets add store-role --source encrypted --host bao.example.test
forgecommand secrets add store-secret --source encrypted --host bao.example.test
forgecommand secrets store set --address https://bao.example.test:8200 --role-id-key store-role --secret-id-key store-secret
forgecommand secrets store test
```

A private certificate authority for the key store is a file in `<state directory>/keys/` (mode 0600 or 0644, not writable by others) named with `--ca-file`. The controller keeps its token in memory only and renews it or logs in
again; replace the secret ID with `forgecommand secrets rotate store-secret` (it is proved with a login first). The file must be a regular file in a `keys` directory that only the controller's user can change. Each login uses up one use of a
limited-use secret ID (`secret_id_num_uses`), so give the role a secret ID with enough uses (or none limited), or renewals by login will fail. A 403 from the store is checked with `lookup-self` before any new login.

**3. Connect a hosted API and use it.** The connection names the API it speaks, its address, the model and the key; the key must be bound to the address's host. The address is where the API's paths start: for `openai-chat` it includes the version
(`https://api.example.test/v1`, and `/chat/completions` is added); for `anthropic-messages` and `google-gemini` it is the host alone (`https://api.example.test`), because those paths carry their own version. The example below is for `openai-chat`:

```text
forgecommand models add hosted-api-one --kind hosted-api --api <api> --base-url https://api.example.test/v1 --model <model> --key hosted-one
```

The `api` values are `openai-chat` (a chat-completions API: OpenAI and any OpenAI-compatible hosted endpoint; an effort of minimal, low, medium or high is sent as `reasoning_effort`), `anthropic-messages` and
`google-gemini` (these two have no effort setting here). A private certificate authority for a hosted API is trusted by setting `SSL_CERT_FILE` (or `SSL_CERT_DIR`) in the service's environment; no certificate authority file option exists for hosted APIs. `models test` and a key test call the provider, so turn cloud connections on first. Then:

```bash
forgecommand models test hosted-api-one
forgecommand settings set cloud.connections on
forgecommand jobs qualify hosted-api-one reviewer
forgecommand jobs assign reviewer hosted-api-one
```

`models test` makes one model-list call with the key ("found, and the key was accepted"); no prompt is sent. Qualification is the same short synthetic suite as for an agent command-line tool and is bound to the API, the
address's host, the model and the effort, never to the key. Cloud connections must be on and the repository granted for the entry to be used.

**4. Rotate.** Rotation stores the new value as pending, proves it with one small call for every connection that uses the key, and only then switches; if any proof fails nothing changes and the error names the
connection and the cause.

```bash
forgecommand secrets rotate hosted-one
forgecommand secrets rotate hosted-one --host api.example.test --host api2.example.test
forgecommand secrets test hosted-one
forgecommand secrets remove hosted-one
```

- `encrypted`: type or pipe the new value. An SSH key is not typed: name its new key file with `--key-file PATH`, or pipe the file in (one or the other, not both). Changing `--host` needs the value entered again; a hosts change that would leave a connection outside its key's hosts is refused.
- `systemd`: replace the credential file, restart the service, then run `forgecommand secrets rotate NAME`. The controller proves the value it now sees; if the proof fails the old record stays but the credential on disk is already
  replaced, so put the old value back and restart to return to it.
- `openbao`: put the new value in the store (or `--enter-value` to have the controller write it where the policy allows), then run `forgecommand secrets rotate NAME`; the newest version is proved and pinned. If the proof fails the controller keeps using the old pinned version, but the store's latest version is still the bad one: fix or replace it in the store before rotating again. A store secret belongs to one key only.
- `--expires none` clears a stated expiry; leaving `--expires` out keeps it.
- `secrets remove` is refused while a connection (or the key store setting) uses the key. A key marked refused by its provider is tested again with `forgecommand secrets test NAME`.

**5. Status.** Each key that needs attention has an item: one the provider refused ("the provider refused the stored key NAME" and the exact rotate command), one **14 days before its stated expiry and after it**, and one that must
be entered again on this machine. A key in order has no item. `forgecommand jobs show` names a hosted entry the provider refused and the command that replaces its key.

**6. Entering keys on the Admin page (optional, off by default).** Only the workstation turns it on or off:

```bash
forgecommand settings set keys.admin_entry on
forgecommand settings set keys.admin_entry off
```

When on, an administrator who signed in as a person can add or rotate a key in the Admin page's **Stored API keys** section with a fresh proof of presence (the current authenticator code, or a single-sign-on sign-in from the
last five minutes), five attempts per account per hour. Admins can always see the keys and choose an existing key for a connection. Backups and the audit trail hold the key's name and version, never its value.

## Policies, limits and repository groups (Stage 17b.3a)

Schema 54 (migration `054_groups_policies_and_limits.sql`) adds `policy_document_versions`, `repository_profile_assignments`, `repository_group_events` and `repository_group_actions`, and rebuilds
`capacity_policy_activations` once (every row is copied and checked; the numbering is untouched) so that a change made in the controller can be recorded with its own source. The upgrade is the usual
backed-up one and rewrites no history. **A fresh install has no group. The first start after the upgrade imports the three files as version 1** (`config/policies.json`, `config/retry-policy.json`,
`config/capacity-policy.json`), exactly as they are and audited as `POLICY_VERSION_RECORDED`, so nothing widens and every repository composes to exactly the policy it had. If a file has a profile that cannot
be used, it is still imported as it was (that profile is refused where it is used, as before) and the audit row names the problem; fix it with `forgecommand policy import`. A policy or retry file that cannot be
read at all still stops the first start, as before. An unusable capacity file is not imported: new claims stay refused until a corrected file is imported.

**Where to change things.** `policy show` lists the controller's current policies and retry rules; `policy history` says who changed what, when and why (a check's command is never shown); `policy export` writes a
file that `policy import` reads; `policy import` shows the differences and every weakened rule, then asks y/N.

```bash
forgecommand policy show
forgecommand policy history --limit 5
forgecommand policy set flag example-profile human_approval true
forgecommand policy set retry TIMEOUT --max-retries 1 --delays 30
forgecommand policy export policies-backup.json
forgecommand policy import policies.json
forgecommand limits show
forgecommand limits set-pool example-pool 3 --group example-group
forgecommand groups create example-group --label 'Example group'
forgecommand groups add example-group example/repo
forgecommand groups share example-group --to Alex --level read
forgecommand groups cloud example-group grant
forgecommand policy set repo-profile --group example-group example-profile
```

Editing a file under `config/` after the first start changes nothing by itself: import it. On the Admin page the same changes are one field at a time, and the page refuses (with the exact command above) what only
the workstation may do. The first lines of a refusal say why: granting push, merge, self-deployment or public sync, changing the commands the controller runs as checks, turning off human approval of high-risk work,
or creating or assigning a profile that does any of those.

**Groups.** A group names registered repositories; it grants nobody anything. `groups share`, `groups cloud` and `policy set repo-profile --group` act on the group's **current members** only, each after a preview with
a line per repository; the owner rule of sharing one project holds for each member, and one refusal stops the whole action. Adding a repository later gives it nothing: `groups add` prints which of the group's earlier
actions it did not receive. `groups delete` is refused while a capacity pool or a policy assignment made through the group names it. `groups show` lists the group, what names it and what was applied to it.
A share or a cloud grant applied to a group is one all-or-nothing change: if any member cannot be changed, none is, and nothing is recorded. A capacity pool that names a group counts the group's current
members, so adding a repository to such a group starts limiting it at once and removing one stops the pool limiting it; the preview says so and lists the removal as a weakened rule. `policy import` shows the
differences against the version that is current when you run it; if someone changes the policies while you are reading them, the import is refused and nothing is changed: run it again to see the new differences.

**Backups and restore.** The database copy holds the new tables, so a restore brings back the controller's versions, assignments and groups exactly. The policy, retry and capacity files stay in the backup's
configuration set so that they can be imported; a restore does not re-import them (the database's versions win). After restoring on another machine, check `forgecommand policy history` before changing anything.

**Before going back to a release older than schema 54.** That release reads the three files under `config/`, not the controller's versions, and restoring a pre-upgrade backup also loses every change made in the
controller since. So first write the current versions to files with `forgecommand policy export --document policies policies.json`, `forgecommand policy export --document retry retry-policy.json` and
`forgecommand policy export --document capacity capacity-policy.json`, check them against the files under `config/`, and put the ones you want to keep in place of the files the older release will read.
Without that, the older release uses the files as they were before the upgrade.

**If something goes wrong.**

| What you see | Why | What to do |
|---|---|---|
| "These policies changed since you looked; review them again." | Someone else changed the policies after you opened the page or ran the plan. | Reload the page, or run the command again; nothing was changed. |
| "... would not be valid ... A document that is not valid is never stored" | The change, or the file you imported, breaks a rule the controller checks when it uses the document. | Read the reason, fix it, and import again. The controller keeps using its current version. |
| "This change can be made only at the workstation" | The change grants authority, changes the commands the controller runs as checks, or turns off human approval of high-risk work. | Run the command the message prints at the workstation. |
| "The owner rule stops this for N repositories, so nothing is shared at all" | A group share is refused for at least one member. | Share those repositories one by one as their owners, or ask an administrator. |
| "The capacity pool(s) ... limit this group" when deleting a group | A pool names the group. | Remove or change the pool first (`forgecommand limits remove-pool example-pool`). |
| `capacity_policy_invalid` on a claim | The capacity file could not be used when the controller first started. | Export the pools with `forgecommand policy export --document capacity capacity.json`, correct the pool the reason names, then `forgecommand policy import capacity.json`. |

## Group work and change sets (Stage 17b.3b)

Schema 55 (migration `055_group_work_and_change_sets.sql`) adds `work_sets` (one immutable row for each group request: the group, the id of the event that created it, the member snapshot and whether the planner
used a cloud route), `work_set_members` (append-only: one row for each member and plan version, so a member planned again gets a new version), `change_set_decisions` (immutable: one APPROVED or REJECTED row for each
round and set digest) and a nullable `approved_sha` column on `dependencies`. All are empty after the upgrade; the upgrade is the usual backed-up one and changes no existing row. A set's state is never stored: it is
derived from the steps, so after a restart the same state is derived. A group request persists every member objective, the set rows and the request links in **one** transaction.

```bash
forgecommand changeset show set-0123456789abcdef
forgecommand changeset approve set-0123456789abcdef
forgecommand changeset reject set-0123456789abcdef --directions 'plain words for the next attempt'
forgecommand task show TASK_ID
```

`task show` names the set a step belongs to and says that it is decided together. `forgecommand attention` lists one item for a set that waits for a decision (not one for each step). In SHADOW mode a set approval
writes one `TASK_APPROVED` row for each member step and nothing merges. A later step of the same repository starts from the approved change; with several approved changes the controller makes a merge commit in that
step's own worktree (no branch, no push), and a conflict stops the step before any agent runs.

**Before going back to a release older than schema 55.** That release refuses to start on a schema-55 database, so going back needs the pre-upgrade backup restored. Restoring it removes every set and decision, and a set that is still being worked on is lost with them.

| What you see | Why | What to do |
|---|---|---|
| "You cannot ask for work in 'example/repo': asking for work needs at least edit access" | Asking for work needs Edit on the project. | Ask the owner or an administrator to share it at the Edit level. |
| "The set changed after you looked at it, so nothing was approved" | A step moved after you opened the set. | Run `forgecommand changeset show` again and decide on what it shows. |
| "A step has stopped ... so the set cannot be approved" | A step failed, was canceled or stopped, or its repository left the group. | Run the `forgecommand task show` command the message prints, then retry or cancel that step, plan its repository again with directions, or reject the set. |
| "was run on a change that has since been sent back or replaced" | A step started from a change that was later rejected or planned again. | When it waits for your decision, reject the set to send it back too, or cancel it. |
| A step stopped because approved changes could not be combined | Two approved changes conflict. | Use "Plan again with directions" for the step, saying which change should win. |

## Machines that connect to the controller (Stage 18a)

Schema 56 (migration `056_worker_machines_and_activity.sql`) adds the tables behind this section: `enrollment_codes`, `machine_identities` (with an append-only `machine_identity_events` history), `machine_certificates`,
`worker_jobs` with their `worker_job_commands`, `worker_job_inputs` and `worker_job_artifacts`, `recovered_work`, and `activity_events` and `activity_streams` (the live activity of every step, local or remote). All are empty after the
upgrade; the upgrade is the usual backed-up one and changes no existing row. **Before going back to a release older than schema 56.** That release refuses to start on a schema-56 database, so going back needs the
pre-upgrade backup restored. Restoring it removes every enrolled machine, its certificates, its jobs and the recorded activity.

Nothing here is on until you turn it on. Without `--worker-listen` the controller opens no worker port, makes no certificate authority and talks to no machine. The workstation's own agent runs exactly as before.

### Turn on the worker listener

The listener is a separate door from the dashboard and the authenticated API: its own address, its own TLS 1.3 certificate, and a client certificate for everything except enrolling. Give it the address machines connect to and the
names that address is known by (they go into the controller's certificate):

```bash
forgecommand serve --worker-listen 192.0.2.10:9443 --worker-name worker.example.test
```

`--worker-name` is repeated for each name or address a worker may use. Listening on every interface (`0.0.0.0` or `::`) needs `--worker-allow-unspecified-bind`. The first start makes the machine authority in the controller's state
directory (a private key that never leaves it, mode 0600). Needs OpenSSL 3.0 or newer on the controller; the controller says so plainly when it is missing. Add the option to the service's command line; nothing else changes.

### Enroll a machine

1. An administrator makes a one-time code for the machine ID. It is shown once, works once and is valid for one hour unless you say otherwise:

   ```bash
   forgecommand machine code create --machine-id example-machine
   forgecommand machine code list
   forgecommand machine code revoke --token TOKEN --reason 'not needed'
   ```

   The command prints the exact line to run on the machine. The code carries the controller's authority fingerprint, so the worker checks it is talking to the right controller before it sends anything.
2. On the machine, as a user that holds no repository credentials: record the model endpoints it uses with `forgecommand-worker endpoint add` (see below; a machine that hosts its own model server has `forgecommand-worker setup` write its endpoint instead), run the self-test, then enroll:

   ```bash
   forgecommand-worker self-test
   printf '%s' 'CODE' | forgecommand-worker enroll --controller worker.example.test:9443 --code -
   ```

   The self-test checks the sandbox starts, an agent can reach only its declared model endpoints, the system folders are read-only, git works and the agent program is installed. A machine whose sandbox or network
   restriction does not work is refused when it enrolls, and told why. `--code -` reads the code from standard input, so it never appears in the
   machine's process list; the command `machine code create` prints already has this form.
3. The machine is now **quarantined**: visible on the Admin page and in `forgecommand machine pending`, with what it reported, and given no work.
4. An administrator **or an operator** approves it, choosing its trust zone, the repositories it may work on and how many steps it runs at once. Only an administrator may choose `--trust-zone managed`, which also
   lets the machine receive a request's documents; an operator approves `restricted` machines.

   ```bash
   forgecommand machine approve --machine-id example-machine --trust-zone restricted --repository example-org/example-repo --concurrency 2 --actor operator --reason 'our build machine'
   forgecommand machine refuse --machine-id example-machine --actor operator --reason 'not ours'
   ```

   Approval is **not** complete when you press the button. The controller offers the machine one small test job: change one file in a throwaway repository, in the machine's sandbox, with a model this controller has
   qualified. The controller checks the result itself (one commit, only the expected file, the expected content). The machine becomes **approved** and can be given work only if the test passes; if it fails, the machine stays
   quarantined and `forgecommand machine show --machine-id example-machine` says which check failed. Approve again to retry.
5. Start the worker as a service on the machine. `forgecommand-worker setup` (choice 2, a machine that runs agents) does this itself: after enrolling it asks for the agent program and the model server, writes both into `worker.json`, starts the worker as a user service and only then prints the approve command from step 4, so run that command after setup finishes. A worker enrolled with `enroll` alone is started with `forgecommand-worker run`.

A machine that nobody approves within 30 days of enrolling is refused (its certificate stops being renewed); make a new code under a new machine name if you still want it. The listener's own certificate is
renewed by the running service before it expires; nothing needs restarting.

`worker.json` (in the worker's own folder, mode 0600, no secrets; `forgecommand-worker setup` writes the agent program and the endpoint) holds the controller address, the machine ID, how many steps run at once, the agent program's path and the model endpoints the machine serves
(`name`, `url`, `model_identity`, `served_model_id`, and optionally the context size). A machine can run only a model that this controller has qualified: an endpoint whose model identity matches none of the controller's
qualified endpoints is shown as "not qualified here" and is never used.

`forgecommand-worker endpoint list` shows the recorded endpoints (`--json` for scripts). `endpoint add` and `endpoint remove` show the endpoints before and after, with a plan digest, and change nothing (exit 4)
until you run the same command again with `--confirm DIGEST`; the change is then made with a backed-up copy of `worker.json`, read back with the worker's own checks, and undone if they fail. `add` also checks that the model
server answers at its address and lists the served model. Take the model identity from the controller: `forgecommand capabilities` shows it after "model" on each line. A name that is already recorded must be removed first. Run it as the
account that runs the worker, never as root, then restart the worker service.

```bash
forgecommand-worker endpoint add model-server-1 --url http://model-server-1.example.test:8000/v1 --model-identity example/model-a --served-model-id model-a
forgecommand-worker endpoint add model-server-1 --url http://model-server-1.example.test:8000/v1 --model-identity example/model-a --served-model-id model-a --confirm DIGEST
```

An endpoint may also name `identity_sources`, with the same shape as a controller endpoint's: `{"harness": {"kind": "container-image", "engine": "podman", "container": "example-server"}, "configuration": {"kind": "files", "paths": ["/etc/example-server/config.yaml"]}}`
(either part may be left out). The worker then shows which model server it serves in every report and at the end of each step: the served model's name and digests of the catalog, the server program and its configuration files,
never file contents; a source it cannot read is named in `could_not_read`. A file's digest is reused while the file is unchanged, for at most ten minutes. Upgrade order for this field: the controller first, then each worker, in the same window
(a controller before this release refuses a report that carries it).

### Look at, renew and revoke a machine

```bash
forgecommand machine list
forgecommand machine show --machine-id example-machine
forgecommand machine revoke --machine-id example-machine --actor operator --reason 'retired'
```

`show` gives the state, the certificate's expiry, the last contact, the approval and the machine's jobs. A certificate lives 30 days; the worker renews it automatically in its last seven days, over its current certificate.
**Revoking** takes effect on the machine's next request, even though the old certificate still chains to the authority, because the controller checks every request against its own records. A revoked machine's running steps
are asked to stop as a cancel does, and it can only enroll again with a new code. The worker's own commands: `forgecommand-worker status` (what the controller says about this machine and the jobs it holds) and
`forgecommand-worker self-test`.

### A model server on another machine: telemetry for qualification (FC-46)

A telemetry grant lets a machine's worker report its restarts, out-of-memory kills and swap use for one model endpoint, so that qualification can read them. Grant and end it with:

```bash
forgecommand machine telemetry-grant --machine-id example-machine --endpoint model-server-1 --actor admin --reason 'qualify the model server on this machine' --expires-days 30
forgecommand machine telemetry-revoke --machine-id example-machine --actor admin --reason 'qualification finished'
```

A grant is not an approval. The machine stays quarantined (or approved, if it also does work) and gets no work. There is one active grant per machine; `--expires-days` defaults to 30. Revoking ends it at once. Both commands need an interactive terminal and are audited.

Upgrade order: update the controller first, then each worker, in the same maintenance window. A controller from before this release refuses a worker report that carries the new fields.

The steps on the model server's machine and the wizard's questions are in the [Set up with the wizard](../guides/setup-wizard.md#the-model-server) guide.

### While a machine works

The machine asks the controller for work (a long wait of up to 25 seconds); nothing connects in. For a step it receives a grant, downloads its inputs (the task packet and a git bundle of the base commit, each checked against
a recorded sha256), runs the agent in its sandbox with its own supervisor and ledger, and reports a heartbeat every 15 seconds and a numbered, redacted activity feed. The step's result comes back as a git bundle and a result
packet. A machine that is revoked or refused after it finished a step is not asked for that result: the step waits for a person, who retries it on another machine or cancels it. Nothing a machine sends is trusted: the controller imports the bundle into a **quarantine reference**, re-creates the change in its own working copy, runs its own verification, and only then does the usual review
and decision happen. A step's activity is shown live on the Work page, for a local and a remote step alike.

If the controller cannot hear a machine, the step is held for ten minutes (`RECONCILE_PENDING`), then marked stalled, its claim released and its machine recorded as not answering. What happens next is a setting:

```bash
forgecommand settings set remote.silent_machine retry
forgecommand settings set remote.silent_machine offer
```

`retry` (the default) retries the step at once on another qualified machine, if there is one. The machine that went silent is never given that step again, and gets no new work until it has handed that step's state over (or an administrator declares it lost). `offer` stops and asks a person first. A worker that cannot reach the controller for the length of its lease fences itself: it stops
its agent and keeps its working copy.

**How long a stop may stand before the Agent Map says it is unconfirmed.** Canceling a task is a request until the controller has the proof that the work ended. The Agent Map shows **Stop requested** for that time and
**Unable to confirm the stop** once it has stood for the deadline without proof. The deadline is a setting, in whole seconds from 30 to 3,600, and 120 by default:

```bash
forgecommand settings set work.stop_unconfirmed_after_seconds 300
```

It changes only what the map shows. It never changes a task and never cancels, retries or completes anything, and an older settings document that does not have it keeps its digest and uses 120. Like every setting, a change is planned and previewed first (the preview says what it will do), then stored as a new settings version with an audit row. A number below 30 or above 3,600, text, and true or false are refused in plain words and nothing is changed.

**Recovered work.** If a machine comes back after the controller moved on, or a step is interrupted or canceled, the machine is asked to hand over what it has. That work is imported as **evidence only**: kept under a
quarantine reference, listed on the stopped-work view of the task, never applied to the task or a branch. The machine releases its copy only after the controller has confirmed the import. A machine that is lost for good
is declared so with `forgecommand machine abandon --machine-id example-machine --actor operator --reason 'machine destroyed'`, which releases what the controller holds and hands the work to a person.

| What you see | Why | What to do |
|---|---|---|
| The machine cannot connect | The listener is off or the name is not in the controller's certificate. | Start `serve` with `--worker-listen` and a `--worker-name` for the name the machine uses. |
| "The controller you reached is not the one the enrollment code names" | The code was made by another controller. | Make a new code on the controller you meant. |
| "That enrollment code has already been used" | A code works once. | Make a new code. |
| Machine stays "waiting for its test job" | The test job was offered but the worker is not running, or the controller has no qualified model that the machine serves. | Start `forgecommand-worker run`; check `forgecommand machine show --machine-id ID` and qualify the model on this controller. |
| Machine shows "its test job failed" | One of the controller's checks failed. | Read the failed check in `forgecommand machine show --machine-id ID`, fix the machine, approve again. |
| A step is stalled with "the machine went silent" | No heartbeat for ten minutes. | Check the machine; the step is retried or offered by the `remote.silent_machine` setting. |

## Agents as Kubernetes pods (Stage 18b)

Schema 57 (migration `057_kubernetes_clusters.sql`) lets a Kubernetes cluster be one machine that runs each step's agent as a pod. It adds `cluster_configs` (a cluster's versioned configuration), `cluster_checks` (what
the controller proved about each version), `pod_job_tokens` (the one-use credential of each step's pod), `cluster_pods` and `cluster_events` (what the cluster says about the pods the controller made), a `kind` on
every machine (an existing machine becomes a `WORKER`), the isolation a step's pod measured, and the job a pod's certificate is good for. All new tables are empty after the upgrade, every existing row is kept, and
the upgrade is the usual backed-up one. **Before going back to a release older than schema 57.** That release refuses to start on a schema-57 database, so going back needs the pre-upgrade backup restored; restoring it
removes the clusters, their checks, tokens and recorded pod evidence.

**Kubernetes is off until you add a cluster.** With no cluster the controller makes no Kubernetes request, starts no watch thread and behaves exactly as before. A cluster is added by an administrator at the
workstation; nothing in the product names a cluster, a registry or a model.

### What a cluster needs

- **An image**, built from `deploy/docker/Dockerfile.worker` (a reference recipe) or your own, pushed to a registry the cluster can pull from, and given to ForgeCommand **pinned by its digest**
  (`registry.example.test/forgecommand-worker@sha256:...`). A tag is refused. ForgeCommand never builds or pulls an image itself; for every step it checks that the pod really ran the configured digest.
- **A namespace** for the pods, and **the controller's account** in it with exactly the permissions printed by `forgecommand cluster rbac --print --cluster-id ID` (Jobs: create, get, list, watch, delete; Pods: get, list, watch;
  pod logs: get; events: list, watch; network policies: get, list). No Secrets, no namespaces, no changes to roles, no exec and no port-forward, ever.
- **A network plugin that enforces NetworkPolicy**, and the policy printed by `forgecommand cluster policy --print --cluster-id ID`: a pod may reach only the declared model servers and the controller's worker listener, each by address and
  port, and nothing else (no name lookup, no cluster API, no other pod). The cluster's operator applies it; ForgeCommand only reads it.
- **The worker listener** running (`forgecommand serve --worker-listen ADDRESS:PORT --worker-name worker.example.test`) at an address the pods can reach, and **model servers at private addresses** the pods can reach.
  Addresses are literal (a network policy cannot name a host and a pod is given no name lookup).
- **A way for the controller to reach the cluster's API:** from inside the cluster (`"mode": "in-cluster"`, the controller's own service account), or from outside by the API's **host name**, its authority
  certificate and a **stored key** holding the account's token, bound to that host name (`forgecommand secrets add example-cluster-token --source encrypted --host cluster.example.test`). Never a kubeconfig file.
- **Pods that can start a sandbox**, or an administrator's decision to accept a lower trust level (see below).

### Add, check, approve

1. Add it with the guided form: one option per setting, with what you leave out asked for at a terminal (without a terminal the command names every missing option). It shows the whole plan (the authority
   certificate as its sha256 and subject, never the certificate itself) and a digest, and stores nothing (exit code 4) until you run the same command again with `--confirm`:

   ```bash
   forgecommand cluster add --cluster-id example-cluster --access outside --server https://cluster.example.test:6443 --ca-certificate ca.pem --key example-cluster-token \
     --namespace example-namespace --image registry.example.test/forgecommand-worker@sha256:<64 hex digits> --architecture x86_64 --agent-executable /opt/agent/bin/agent \
     --cpu-limit 2 --memory-limit 4Gi --controller-address 10.0.0.10 --controller-port 9443 --controller-server-name worker.example.test --isolation sandbox \
     --endpoint-name model-server-1 --endpoint-address 10.0.0.20 --endpoint-port 8000 --endpoint-model-identity example-provider/example-model --endpoint-served-model-id example-model \
     --certificate model-server.pem --reason 'our first cluster'
   forgecommand cluster add ...the same options... --confirm DIGEST
   ```

   The guided form adds one model server (`--certificate FILE` pins it over https; `--plain-http-statement TEXT` is the written acceptance of plain HTTP); add more afterward with `forgecommand cluster endpoint add`.
   Optional settings: `--cpu-request`, `--memory-request`, `--active-deadline-seconds`, `--start-window-seconds`, `--work-volume-size`, `--tmp-size`, `--canary ADDRESS:PORT` (repeatable) and `--pods-reach-listener-unchanged` (on `cluster change`, `--no-pods-reach-listener-unchanged` turns it off again).
   `cluster add` refuses an ID that another machine already uses at the plan step, before any digest is printed.
   For automation, `--config FILE` takes the whole configuration as JSON instead, with no plan step (the two cannot be mixed); `forgecommand cluster example` prints one to start from (the example names nothing real; nothing in it is a default).

   The configuration holds how the controller reaches the API, the namespace, the pinned image, the agent program's path in the image, the pod's resource limits (a processor and a memory limit are required), the
   most time a pod may run, the time a pod has to start and report in, the model servers and the controller's address the pods use, a few canary addresses a pod must not be able to reach, and the isolation (below). One optional setting, `pods_reach_listener_unchanged` (off), says the cluster's network does not change the source address of
   a pod's traffic to the controller; with it on, a pod's credential is accepted only from the address the cluster gave that pod. When the controller itself runs in the cluster from the Helm chart,
   `workerListener.enabled` and `kubernetesWorkers.enabled` render the listener and exactly the Role that `cluster rbac --print` lists; the chart never renders the worker pods' network policy.
   The cluster is added **quarantined**: visible, given no work.
2. Give the cluster's operator what to apply, and apply nothing yourself:

   ```bash
   forgecommand cluster rbac --print --cluster-id example-cluster
   forgecommand cluster policy --print --cluster-id example-cluster
   ```

   Both print pure JSON that `kubectl apply -f -` accepts. `--subject` and `--subject-kind` name the account the controller acts as.
3. Check it:

   ```bash
   forgecommand cluster check --cluster-id example-cluster
   ```

   The check asks the cluster (a SelfSubjectAccessReview) whether the account has every permission it needs; compares the network policy's **effect** with the one this configuration needs (another policy that selects the
   worker pods and has any egress or ingress rule is refused, however it names the pods (by job label too); a pure deny-all policy only denies and is accepted); and runs a **probe pod**, the same pod a step runs in without a credential, that must show that the controller's
   listener is reachable (and is the controller it was told to trust), that every model server answers, that the cluster's API, the name servers and the canary addresses are all unreachable, and that it ran the pinned
   image. A cluster whose network plugin ignores NetworkPolicy fails here. Each failure says what failed, why it matters and the command that fixes it. The result is recorded for the configuration version that was
   checked. The probe pod counts against the cluster's pod limit like a step's pod: a check of an approved cluster that is already running as many pods as it was approved for waits ("Nothing was checked or
   recorded") and is run again when a step has finished, so a busy cluster is never made to look broken.
4. Approve it, with the machine commands. A cluster that passed its check is approved by an administrator or an operator (an operator for `restricted`; an administrator for `managed`, which also gives the pods a request's
   documents); the approval records the configuration version and isolation it is bound to:

   ```bash
   forgecommand machine pending
   forgecommand machine approve --machine-id example-cluster --trust-zone restricted --repository example-org/example-repo --concurrency 2 --actor operator --reason 'our first cluster'
   ```

   `--concurrency` is the most pods running at once. As for a worker, approval completes only when a small test job (one file changed in a throwaway repository, checked by the controller) has run **through a pod of
   the cluster** and passed. The controller launches that pod itself; `forgecommand cluster show --cluster-id example-cluster` says where the cluster stands.

### Look at a cluster

```bash
forgecommand cluster show
forgecommand cluster show --cluster-id example-cluster
forgecommand machine show --machine-id example-cluster
```

The Admin page's Machines section lists each cluster with its configuration version, its last check and test job, its isolation, its pods running against the limit and, for a pod-only cluster, the lower-trust marking. The Work page's
activity panel shows, for a step that ran in a pod, **what the cluster says about it** (the pod's phase, the reason it waits or ended, the latest events and a short log tail), labeled "from the cluster (untrusted)": a
cluster's words are cleaned, redacted and cut to a few hundred characters, and are never a reason to trust or reject a result.

### Change a cluster

```bash
forgecommand cluster change --cluster-id example-cluster --active-deadline-seconds 1800 --reason 'a shorter deadline'
forgecommand cluster change --cluster-id example-cluster --active-deadline-seconds 1800 --reason 'a shorter deadline' --confirm DIGEST
forgecommand cluster check --cluster-id example-cluster
```

`cluster change` takes any of the setting options (not the model-server ones: those stay `cluster endpoint add|remove`), builds the new version from the current one and changes only what you name; the first command prints what
changes (before and after) and a digest, the second stores it, and it refuses when nothing differs or when the cluster changed since the plan. `--config FILE` still works for automation. A change is a new, append-only configuration version. The cluster is **not dispatchable** until that version has passed its check **and** its test job again (the controller runs the test job by itself once the check has
passed); steps that were already running keep running. `forgecommand cluster show` says which configuration version the approval was made for and which is current. A cluster's isolation cannot change once
it has been approved (even while its test job is still running): revoke it and add it again under a new ID, so it is approved for what it now is.

### While a step runs in a pod

For each step the controller (1) checks the cluster is ready, that the network policy is exactly the expected one and that the cluster would admit the pod (a create with `dryRun=All`), so an admission refusal comes back
in plain words before anything is claimed; (2) offers the step as it offers one to a worker, mints a one-use token for it and creates a **Job** (named from the step, so a repeated launch finds the same one;
`backoffLimit 0`, a deadline, a time to live, a non-root user, a read-only root, no capabilities, no service-account token, no Secret); and (3) watches the cluster (one watch thread per cluster, evidence rows only).

The pod's first act is to redeem its token **once** for a certificate that is good for that one job and ends with its lease (the controller gives it only to a pod the cluster shows as running its pinned image,
and the pod asks again, with a growing wait, for as long as the cluster's start window lasts if the controller or the cluster is slow); then it proves, before it is given any input, that it is cut off from the network (the API
address, the name servers and the canary addresses must be unreachable) and isolated as its cluster was approved for, and reports both. A pod that fails either **runs nothing**, and the step says why. After that it is
the same worker as anywhere else: the same inputs, sandbox, heartbeat, activity feed, result bundle and recovered work, the same quarantine, re-creation, verification and review on the controller.

**Cancel** is the heartbeat command first; after a short grace the controller deletes the Job (`propagationPolicy=Background`) itself. A cancel finishes only when the Job answers 404 **and** no pod carries its label; if the
cluster does not let go, the cancel stays pending and the capacity stays held. A pod that is **ended by the cluster with a warning** (a drain, an eviction, preemption or the Job's deadline: SIGTERM, then two minutes) stops its agent and hands over its partial work first, and a pod stops itself
three minutes before the Job's deadline; the partial work arrives as quarantined evidence, never applied. A pod that **goes silent**, or is killed without warning, loses its partial work with its storage; the
controller records that loss. A pod the cluster kills (out of memory, deadline) is noticed from the cluster's evidence and its step is stopped with the cluster's reason. A pod that went quiet still counts against the
cluster's pod limit until the cluster confirms it is gone, so no new pod starts beyond the approved number.

| What you see | Why | What to do |
|---|---|---|
| "The cluster refused the pod before it started: ... denied the request" | An admission rule said no to a dry run | Ask the cluster's operator which rule; the step has not started |
| "The cluster's quota is used up" | A quota refused the Job or its pod | Raise the quota or wait; the step has not started and is tried again |
| "The cluster has no network policy fc-egress-..." or "is not the one this cluster's configuration needs" | The policy is missing, changed or widened | `forgecommand cluster policy --print --cluster-id ...`, have it applied, check again |
| "Another network policy ... allows traffic of its own (in or out)" | A second policy can select the worker pods and has an egress or ingress rule | Narrow it so it does not select pods labeled `forgecommand-cluster=ID` |
| "cluster ... already holds N pods (it is approved for M at a time)" | The approved number of pods are running, or a quiet pod is not yet confirmed gone | Nothing: the next pod starts when there is room |
| "the pod has containers the controller did not ask for" | An admission webhook added a container (a sidecar) to the pod | Exclude the namespace from the injection; the step is retried |
| "The step did not start: no node could run the pod in 5 minutes" | The cluster could not schedule the pod | Free capacity, or reduce the pod's requests; the step is retried |
| "the pod could not show that it is cut off from the network" | The network plugin ignores the policy | Use a plugin that enforces NetworkPolicy; check the cluster again |
| "the pod measured weaker isolation (pod-only) than this cluster was approved for (sandbox)" | Pods lost their user namespace | Fix the cluster's runtime, or approve the cluster at the lower trust level (below) |
| "the pod ran the image sha256:..., not the configured sha256:..." | The cluster ran another image | Check the image reference and the registry; the result was refused |
| "this step's one-time pod credential was used by someone else" | The token was redeemed twice, or by a pod that is not the Job's pod | Look at who can read pods in the namespace; the step is retried |
| A cancel stays "cancel requested" | The cluster still has the Job or its pods | Look at the namespace; the cancel completes by itself when they are gone |

### Lower trust: a cluster that cannot give a pod its own user namespace (D-045)

The worker's sandbox needs a user namespace of its own, which a pod gets only where the cluster supports it. A cluster that cannot is still allowed, as a **lower trust level** that is never silent:

- Its configuration says `"isolation": "pod-only"`. It is approved **only by an administrator**, only as `untrusted` (`--trust-zone untrusted`), and an administrator chooses which repositories may use it.
- **No documents ever reach it** (only a `managed` machine is given a request's documents), and capacity pools and operating profiles can exclude it (an `untrusted` trust zone is below `restricted`).
- The agent runs **without the worker's sandbox**: it is started directly, and the commands it asks to run (its listed checks, approved one at a time) are started directly with the same fixed arguments and caps. The cluster's
  network policy is its only network restriction, which is why a pod-only cluster is checked as strictly as any other. The path is reachable only from `forgecommand-worker pod` with a grant that says `pod-only`.
- Every step's evidence says **"lower trust: no user namespace"**: the approval view, the review card, the activity panel, the Admin page, `machine show` and `cluster show`, from the moment the step is offered (the
  cluster's configuration says so before the pod has reported anything).
- The agent runs as the same user as the worker in the same pod, so it can read what that user can (the pod's environment, the worker's key and certificate) and use the step's routes; the worker marks itself not
  dumpable and, when it stops the agent, ends every other process of the pod's user. On such a cluster treat everything the worker reports as only as trustworthy as the agent; the result is still only evidence that the
  controller quarantines, verifies and reviews. See the [security model](../security-model/README.md#agents-as-kubernetes-pods-the-one-use-token-the-job-certificate-and-a-lower-trust-level-d-037-d-043-d-045-stage-18b).

### Limits

No live cluster is needed to run the tests; the release is proved against a faithful fake of the Kubernetes API. Not included: controller-created namespaces, quotas, roles or network policies, autoscaling, links to cluster
dashboards, exec or port-forward, a two-container pod, persistent volumes for working copies, kubeconfig parsing, building or pulling images, token review or projected tokens.

## Machines reached over SSH, and restarting their model services (Stage 18c)

Schema 58 (migration `058_ssh_machines_and_model_services.sql`) lets a machine be reached over SSH and lets an administrator declare the model services a person may ask to have restarted. It adds `ssh_machine_configs` (an SSH
machine's versioned configuration), `ssh_checks` (what the controller proved about each version), `ssh_sessions` (a record of each session), `declared_services`, `service_restarts` and `machine_commands`, a
`purpose` on every stored key (an existing key becomes an `api` key) and the unit state a worker reports for its declared services. All new tables are empty after the upgrade, every existing row is kept, and the
upgrade is the usual backed-up one. **Before going back to a release older than schema 58.** That release refuses to start on a schema-58 database, so going back needs the pre-upgrade backup restored; restoring it
removes the SSH machines, their checks and sessions, the declarations and the restarts.

**SSH is off until you add a machine, and restarts are off until the workstation turns them on.** With no SSH machine the controller starts no SSH client and opens no session. SSH is the fallback for a machine that
cannot connect out (see "Machines that connect to the controller"): the worker connects out wherever that is possible, and Kubernetes is the way to run agents as pods. Nothing in the product names a host, an
account or a service.

### What an SSH machine needs

- On the controller's machine: the OpenSSH client, version 8.2 or newer (`ssh` and `ssh-keyscan`, found in `/usr/bin` or `/bin`). An older client is refused plainly before any connection. ForgeCommand runs it as a separate
  program; it adds no library. The controller image installs `openssh-client` (Debian's is newer than 8.2). The client looks up the account it runs as,
  so a container needs a `/etc/passwd` line for its user (the image's user 10001 has one; a cluster that runs the pod as another numeric user must keep one for it).
- On the machine: an SSH server, the `forgecommand-worker` program, the agent program and sandbox as for any worker, and an account for the worker with a **locked password** and no other use. The account's folder holds the
  worker's `--root` (for example `/srv/example-worker`): `worker.json` (mode 0600, no secrets: how many steps run at once, the agent program's path and the model endpoints the machine serves, as for a worker that connects
  out, but with no `controller`, no `machine_id` and no certificate) and its ledger.
- A key pair for the controller to sign in with: an **unencrypted Ed25519** key made for this one purpose (`ssh-keygen -t ed25519 -N ''`). The private key becomes a stored key; the public key goes on the machine.

### Add, check, approve

1. **Store the private key** at the workstation. An SSH key is a stored key with the purpose `ssh`: it can be used only to sign in to a machine and is never sent to a provider; an `api` key can never sign in. It is bound
   to the address the machine is reached at, like any stored key. The file is named, never typed, and its text is never shown, logged, put in the settings or kept as a file:

   ```bash
   forgecommand secrets add machine-key --purpose ssh --source encrypted --host ssh.example.test --key-file ~/example-machine-key --yes
   ```

2. **Pin the machine's host key before the first connection.** ForgeCommand never trusts a key just because the machine showed it. Give the whole public host key line (for example the contents of
   `/etc/ssh/ssh_host_ed25519_key.pub` on the machine), or its fingerprint (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`, read on the machine). With a fingerprint the controller asks the machine for its keys with
   `ssh-keyscan`, treats the answer as untrusted, and pins the one key whose fingerprint equals the one you gave; if none does, nothing is pinned and nothing is added.

   ```bash
   forgecommand ssh-machine add --machine-id example-machine --host ssh.example.test --user forgecommand-worker --key machine-key --host-key-fingerprint SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG --reason 'our build machine'
   ```

   The machine starts **quarantined**: it is visible and given no work. The database is the authority for the pinned key: before every connection the controller writes a private `known_hosts` file for the machine from it.
3. **Print the line the machine's account needs** and put it in that account's `authorized_keys`. ForgeCommand prints it and never installs it:

   ```bash
   forgecommand ssh-machine authorized-key --print --machine-id example-machine --worker-program /home/worker/.local/share/forgecommand-worker/RELEASE/venv/bin/forgecommand-worker --worker-root /srv/example-worker --from 192.0.2.10
   ```

   The line is `restrict,command="/home/worker/.local/share/forgecommand-worker/RELEASE/venv/bin/forgecommand-worker --root /srv/example-worker stdio",from="192.0.2.10" ssh-ed25519 AAAA...`. `restrict` turns off port forwarding, agent forwarding, X11 and a terminal; `command=` lets the
   key run only the worker (whatever the controller asks for, the forced command runs); `from=` lets only the controller's address use it.
4. **Check it.** The controller connects with the pinned host key, takes the worker's hello and its first report, and runs the same self-test any worker must pass (the sandbox starts, an agent can reach only its declared
   model endpoints, the system folders are read-only):

   ```bash
   forgecommand ssh-machine check --machine-id example-machine
   ```

   Each finding is in words with the fix. If the controller's service already holds a session to the machine (a worker serves one session at a time), the check uses what that session brought, but **only when that
   session was opened with the machine's newest configuration version**: a session proves the host, port, account, key and host key it was opened with and nothing else. After `ssh-machine change` the service ends the old
   session and reconnects with the new version within a few seconds; until then the check says so and records nothing, and the machine's test job runs only over a session of the version it is for.
5. **Approve it** exactly like a worker, by an administrator or an operator. Approval is bound to the configuration version that passed its check; it is complete only when the machine's small test job has run **over the
   session** and passed:

   ```bash
   forgecommand machine approve --machine-id example-machine --trust-zone restricted --repository example-org/example-repo --concurrency 1 --actor operator --reason 'our build machine'
   ```

6. **Nothing else to turn on.** The running service (`forgecommand serve`) keeps one session for each SSH machine that is not refused or revoked (up to 32), reconnecting by itself with a pause that grows to a minute.

```bash
forgecommand ssh-machine show
forgecommand ssh-machine show --machine-id example-machine
```

`show` gives the pinned key's fingerprint, the session (connected since, last contact, or why it is down), the last check and test job, the steps running and whether the machine is ready for work.

### How the session works

The controller runs the OpenSSH client as a separate process with a fixed command line, and talks the **same worker protocol** over its standard input and output that a machine uses over TLS: the same paths, the same JSON
bodies, the same limits and the same checks, as framed, multiplexed requests (a heartbeat is never held up behind a transfer). The line sets, and nothing from a machine's record can change: `-F /dev/null`, no terminal, no
agent, X11 or GSSAPI forwarding, `BatchMode=yes` (it can never wait for a password), `StrictHostKeyChecking=yes` with the machine's own `UserKnownHostsFile` and `HostKeyAlias`, only the pinned key's algorithm,
`IdentitiesOnly=yes`, public-key authentication only, no forwardings, no proxy, no connection sharing, a 10 second connect timeout and a keep-alive every 15 seconds. It runs with a minimal environment, in its own session, and
inherits no descriptor.

The private key reaches the client through memory: a sealed memory file named by the controller's own `/proc/PID/fd/N`, so the key never touches disk. Where that is not possible a file in a private folder (mode 0600 in a
0700 folder) is used and **removed as soon as the worker's hello shows the key was accepted**; the service removes any left behind by a crash when it starts. `ssh-agent` is never used. The machine's hello also proves the
forced command ran, so a banner or a login script that prints text is reported ("answered, but not with the worker's hello"). The memory file is closed the moment that hello arrives, so its `/proc` name cannot be opened for
the rest of the session.

A worker folder serves **one** machine: the controller's hello names the machine and the folder remembers it, and a hello for another machine is refused, so two machine records cannot share one folder. Adding or
changing a record so that it reaches the same account at the same address and port as another record that is not refused or revoked is refused. A worker serves one session at a time, so checking or rotating the
key of a machine whose session the service holds asks the service to step aside for a moment (a small file in the controller's state folder, which stops mattering by itself after a minute or so); the service
reconnects as soon as the proof is over.

The session is the machine's identity: there is no certificate, and the controller states which machine each session is. Every request is judged against the controller's records, so a machine that is **refused or revoked is
refused on its very next request and its session is closed, and it is never reconnected**. After revoking a machine, also remove the controller's line from the account's `authorized_keys`; the revoke result says so.

| What you see | Why | What to do |
|---|---|---|
| "showed a different host key than the one pinned" | The machine was reinstalled, or something is answering in its place. | The session stays down, and nothing is sent, until you pin the new key: `forgecommand ssh-machine change --machine-id example-machine --host-key-fingerprint SHA256:...`. The machine is checked and tested again before it gets work. |
| "did not accept the key" | The line is not in the account's `authorized_keys`, the `from=` address is wrong or the key differs. | Print the line again with `ssh-machine authorized-key --print --worker-program PATH` (the worker program's full path, printed by its install and by `forgecommand-worker status`) and compare. The controller never asks for a password. |
| "already has a session open" | A worker serves one session at a time; the service holds it, or an earlier one is still ending. | Wait a few seconds, or look at `ssh-machine show`. |
| "The SSH client ... is OpenSSH 7.x" | The client is older than 8.2. | Update the OpenSSH client on the controller's machine. |
| "not ready: ... has not passed its check" | A new configuration version was added. | `ssh-machine check`; the controller then runs the test job. |

### When a session drops

A dropped session **stops the agent at once**. The worker sees its stream end, stops the agent of every running step, **keeps the working copy** and exits. The controller notes the end of the session and ends the lease of the
machine's running steps now, so the silent-machine path starts at once: after the usual short wait the step is retried on another qualified machine (or offered, by `remote.silent_machine`). The next session resumes
from the worker's ledger, reports the steps as fenced, and hands over the partial work, which is imported as **evidence only** under a quarantine reference and never applied. The worker releases its copy after the import is
confirmed.

### Change the key or the configuration

`forgecommand ssh-machine change` appends a new configuration version (it takes the same options as `add`, except that you give only what changes). The machine takes **no new steps until the new version has been
checked and its test job has passed again**; steps already running keep running. To change the sign-in key, rotate it: the new value is stored as pending and proved with **one connect and hello for each machine that
uses it**; only if every one is accepted does the controller switch, otherwise nothing changes:

```bash
forgecommand secrets rotate machine-key --yes
forgecommand secrets test machine-key
```

### Restarting a remote machine's model service

This is for machines whose model servers are their own. It is **off by default and never automatic**. A model service restarts only when **all four** hold, and each is checked again just before the command is sent:

1. **The switch is on.** Only the workstation turns it on: `forgecommand settings set remote.service_restarts on`.
2. **An administrator declared the service** for that machine and the model endpoint it serves (declarations are append-only, and refused while the switch is off):

   ```bash
   forgecommand machine service declare --machine-id example-machine --service model-a --endpoint local-model --actor admin --reason 'a model server of its own'
   forgecommand machine service withdraw --machine-id example-machine --service model-a --actor admin --reason 'no longer restartable'
   ```

3. **The machine's own file lists it.** `/etc/forgecommand-worker/services.json` must be owned by root and writable by nobody else, **and so must every folder above it** (a folder someone else could write would let them swap the file);
   the worker refuses it otherwise and says why in its log. The `unit` must end in `.service`; the `scope` is `system` or `user`; the `endpoint` is the name of one of the worker's model endpoints:

   ```json
   {"schema_version": "1.0", "services": [{"name": "model-a", "unit": "model-a.service", "scope": "system", "endpoint": "local-model"}]}
   ```

   The worker reports the state of each listed unit (active, main process, since) in its reports.
4. **A person asked.** An administrator or an operator (the scope `machine:restart-service`, part of the `dashboard-actions` token preset) sees a preview and confirms; every request is audited. `--now` is an administrator's choice.

For a **system** unit the worker's account needs permission, and it gets exactly that and nothing else: a polkit rule for those units and that account, which the worker prints and never installs. There is no sudo.

```bash
forgecommand-worker --root /srv/example-worker service-rules --print --user forgecommand-worker
```

Install the printed rule as `/etc/polkit-1/rules.d/50-forgecommand-worker.rules` (a user-scope unit is the account's own and needs none).

```bash
forgecommand machine service list
forgecommand machine service restart --machine-id example-machine --service model-a --actor operator --reason 'the model server hung'
forgecommand machine service restart --machine-id example-machine --service model-a --now --actor admin --reason 'the model server hung'
forgecommand machine service cancel --restart-id RESTART-ID --actor operator
```

What a restart does, in order (the Admin page's Machines section shows the same, with Restart and Restart now buttons):

1. The model endpoint is **held**: no new work goes to it from now on.
2. It **waits until no running step uses the endpoint**. An administrator's `--now` interrupts the steps running on it instead (they are stopped as an interrupt stops them, their work is kept as evidence, and each is started
   again); a restart that is only waiting can be canceled, which releases the endpoint.
3. The command travels in the worker's next answer. The worker runs **only** `systemctl [--user] --no-ask-password restart -- UNIT`: no shell, a cleared environment, a 120 second limit, one restart at a time, at most
   one per service every ten minutes. It never starts, stops, enables, edits or reloads anything, and models are never installed or replaced. (The unit's state is read with `systemctl show`, which changes nothing.) It then waits until the
   unit is active with a new main process and the model endpoint answers, and reports.
4. The controller waits for the worker's **next report**, which must show the endpoint **healthy with the same model identity**. A different model keeps the endpoint held: a different model needs its own qualification.
5. The controller runs the machine's **test job** against that endpoint (the same small checked job as for approval).
6. If it passes, the hold is released. In every other ending the endpoint **stays held** with the reason in plain words until a restart works. A restart that never ran anything (the worker refused, or the switch or
   declaration went away while it was waiting) releases only an endpoint it was the reason for holding: it never releases a hold that an earlier failed restart left, and an endpoint is held while *any* restart of it is open
   (two declared services that serve one endpoint cannot be restarted together). A hold is released **only** by a restart that works. If the service's declaration was withdrawn while its endpoint was held, declare it again
   and restart it; there is no other way, so that the endpoint never gets work again without a passed test.
   A worker that ran a restart and then restarted itself before it could report is asked the same thing again; it answers "outcome unknown" (never "nothing ran"), so the endpoint stays held. The worker reads its own
   `services.json` again at every report and just before every restart.

| What you see | Why | What to do |
|---|---|---|
| "Restarting model services is off on this controller" | The switch is off (the default). | At the workstation: `forgecommand settings set remote.service_restarts on`. |
| "is not declared" | No administrator declared the service. | `forgecommand machine service declare ...` (an administrator). |
| "has not said that its own list allows restarting" | The worker has not reported the service: no file, an unsafe file, or the worker is not running. | Check the file and the worker's log on the machine; the machine reports within a minute. |
| "Only an administrator can choose restart now" | `--now` stops running steps. | Ask an administrator, or let it wait. |
| "was restarted a few minutes ago; ... at most once every ten minutes" | The rate limit. | Try again after the time shown. |
| "systemctl said no ... Is the polkit rule installed" | The account may not restart that unit. | Install the rule `service-rules --print` prints. |
| "stays held" | The restart failed, a different model came back, or the test job failed. | Fix the cause on the machine, then ask for a restart again (declare the service again first if it was withdrawn). |
| "outcome is unknown" | The worker restarted itself during a restart, so it cannot say whether the service was restarted. | Check the service on the machine, then ask for a restart again. |

### Limits

Not included: automatic restarts, GPU memory telemetry, sudo rules, port forwarding or tunnels, connection sharing, a session per job, certificates for SSH machines, keys other than Ed25519, a full qualification suite
for each machine, and installing or replacing models. The release is proved against a real OpenSSH server the tests start themselves; a live proof on a machine that needs it comes later.

## Daily routine and attention walk-through

Throughout your work session, run `forgecommand attention` to see everything waiting on you:

```bash
forgecommand attention
```

In a terminal, this opens an interactive walk-through. For each item (approval decision, failed worker to acknowledge, publication to confirm, or blocker), press a single key:

- `a` = approve a task
- `w` = approve with a direction for the rest of the work
- `r` = reject with direction and send back for rework
- `t` = retry a task
- `c` = cancel a task
- `k` = acknowledge a failed runtime
- `x` = clear the emergency stop
- `p` = publish after running the shown git commands
- `d` = show the full diff (approval items only)
- `s` = skip to the next item
- `q` = quit

Other kinds of item (a plan waiting for confirmation, a set of work, an assessment step, a Fleet activation) offer their own keys; the prompt for each item lists the keys it accepts.

When a reason is required (approval, rejection, retry, acknowledge, or clear emergency stop), you are shown a suggested default that you can accept by pressing Enter.

Without a terminal (or with `--list`), `attention` prints the numbered list and shows the exact command for each item:

```bash
forgecommand attention --list
```

## Run one objective

Run these commands only after the fresh-qualification and Fleet-activation
condition above is satisfied. A healthy endpoint alone is not authorization to
dispatch.

```bash
REPOSITORY_ID='example/project'  # CHANGE_ME for another repository
ALLOWED_PATH='README.md'                  # CHANGE_ME
CHECK_COMMAND='python3 -m unittest tests.test_safety'  # CHANGE_ME
forgecommand workers resume
forgecommand resume
forgecommand run "Update the installation example and check its links" \
  --repo "$REPOSITORY_ID" \
  --scope "$ALLOWED_PATH" \
  --check "$CHECK_COMMAND" \
  --risk LOW \
  --watch
```

`--watch` prints one line each time the plan changes and keeps going until the work finishes or stops for you; Ctrl-C ends only the watch, and `--watch-seconds N` stops it after N seconds. The work continues either way: `forgecommand objective show PLAN_ID` follows it.

`run` asks the configured planner (the agent command-line tool where cloud connections are on and the repository is granted, otherwise the qualified local planner) to create a bounded plan, validates it, and conditionally dispatches only eligible local workers. LOW and MEDIUM plans may auto-dispatch. HIGH and CRITICAL plans stop for human approval. Add `--local-only` only when the required local planner and reviewer are freshly qualified.

End a session with:

```bash
forgecommand workers drain
forgecommand pause
forgecommand status
```

## Plan checks and plans that cannot run (Stage 16g)

Every required check in a plan made from the dashboard is validated while the plan is made, before you are asked to
confirm it, with exactly the command rules dispatch uses (`CommandPolicy`). The sandbox runs `python3 -m unittest` with a
test directory or named tests, `python3 -m py_compile` on named repository files, `python3 -m compileall`, and `env
PYTHONPATH=relative/path python3 ...` forms of those. The controller changes only `python` to `python3` (and
`env ... python` to `env ... python3`), records it (a note on the plan, audit `PLAN_CHECKS_NORMALISED`) and changes nothing
else. Any other check goes back to the planner with the exact rejected command and the list above, at most twice per
request (audit `PLAN_REPLANNED`); if it still cannot run the request fails with a plain explanation and no plan to
confirm. Before the plan is shown, the controller also resolves every step's task type and model role through the installed
execution policy and validates the brief and step scopes as repository-relative patterns. It supplies the exact
dispatchable execution-profile pairs to the planner, sends an unsupported pair or unsafe scope back under the same bounded
replan policy, and names the repository when a group member is invalid. A policy that changes or becomes unreadable after the
planner answers blocks the plan and closes its planner record; nothing starts. The command line's `run` does not replan, but it
still blocks an execution pair or scope that dispatch cannot enforce.

Dispatch checks the same rules before it creates an attempt, worktree or lease. A mechanical difference is fixed in the
task's own check list and recorded (`TASK_CHECKS_NORMALISED`), and the task starts. Any other refused check stops the task
before anything is created (`PLAN_DEFECT_FOUND`, task `STALLED`), and the serving controller then makes one recovery attempt
per task (`PLAN_RECOVERY_STARTED` with `mode` `mechanical`, `replan` or `none`): a mechanical fix and an automatic requeue; a
re-plan of the request with the failure as feedback, which waits for a person to confirm it (a failed re-plan leaves the earlier
tasks as they were, with a plain note); or no automatic repair. Temporary causes (model unavailable, time limits) keep the existing
retry policy. `forgecommand attention --details` shows the cause, what was tried and the recorded timeline for each stopped task.

## Assigned skills that cannot be provided (FC-20.4a)

A step stops as BLOCKED when a skill assigned to its task cannot be placed: its stored package is missing or damaged, it is no longer the package the attempt was prepared with, or the step would run on a machine that cannot take skills (one not marked managed, one whose worker does not report skills, one flagged after two skill mismatches in a row, or any machine when the skill has approved scripts). Nothing was started, so no work is lost. The card and `forgecommand attention --details` show the same cause. For a package problem the cause names the skill id. For a step on another machine it names that machine and the skill, and says to run the step here or take the skill away.

To fix it:

1. Find the skill id in the cause, then choose one:
   - **Restore the package.** If the skill is enabled, disable it first (`forgecommand skill disable <skill id>`, planned and confirmed as in the [guide](../guides/skills.md#skill-packages)). Then replace the package with `forgecommand skill edit <skill id> --package <folder>`, and enable it again.
   - **Take the skill away** for this task: `forgecommand skill unassign <skill id> --to <target>`.
   - **For a step on a machine that cannot take skills**, run it on this machine, mark the machine managed if you trust it, update its worker to a build that reports skills, or [clear its skills flag](../guides/machines.md#clear-a-machines-skills-flag). You can also unassign the skill for the project. A step that may use a skill already prefers this machine when a capability here can take it, and waits for its capacity (the deferral says so).
2. Retry the task: `forgecommand task retry "$TASK_ID" --reason "why you want to retry it"`. The next attempt resolves the assignments again.

Each attempt counts toward the task's attempt limit, including one that was canceled before it started. When the limit is used up, no plain retry is offered, and the card says the task cannot be tried again as it is; cancel is the remaining choice. A connection that lists no callable tool never stops a step: it is recorded and not loaded. A connection with a callable tool stops the step as BLOCKED in the pane-based runtime or with the host's network. Callable tool connections stay on this machine in this release, so a step that needs one waits for this machine. A managed machine whose worker reports folders gets a read-only copy of a shared directory when the directory allows remote use; on any other machine a step that needs one stops before it starts. Skill text goes to a managed machine that reports skills.

## Skills that did not pass their checks (FC-20.5a)

A step stops as BLOCKED with one of two causes. Both begin with "assigned capability unavailable: <skill id>", and both show on the card and in `forgecommand attention --details`. Nothing was started. (Two further causes, a skill declared for another agent tool and a skill no format adapter can prepare, are in the next section.)

- **"It did not pass its checks for this agent tool: ..."** The skill's package or declarations fail a check. The words after the colon name the first failures, each with its file or line. To fix it:
  1. Look at every finding with `forgecommand skill inspect <skill id>`, which shows the latest result for each agent tool. To check again after a fix, run `forgecommand skill validate <skill id> --plan` and then `--confirm DIGEST` with the digest it prints. The check changes no setting and no status.
  2. Fix the file or the declaration. To change the package, disable the skill first if it is enabled, replace the package with `forgecommand skill edit <skill id> --package <folder>`, and enable it again, as in the section above.
  3. Retry the task: `forgecommand task retry "$TASK_ID" --reason "why you want to retry it"`.
- **"It could not be checked for this agent tool: ..."** The controller cannot tell which version of the agent program will run the step, so it did not place the skill. Check that the agent program is installed (`forgecommand doctor`), then retry the task as above. The check is made again when you retry.

## Skills that are declared for another agent tool, or that no adapter can prepare (FC-23.2)

Two more causes stop a step as BLOCKED. Both begin with "assigned capability unavailable: <skill id>", both show on the card, in `forgecommand attention --details` and on the Agent Map, and in both nothing was started and nothing was placed. The guide explains the idea in [What an agent gets](../guides/skills.md#what-an-agent-gets).

| The card says | What it means | What to do |
|---|---|---|
| "The skill is declared for other agent tools (<kinds>), not the one this step uses." | The skill's `adapter_kinds` is not empty and does not include the kind of agent tool that runs this step. The audit record's kind is `incompatible`. | `forgecommand skill inspect <skill id>` shows each kind and whether the skill is compatible. Declare the skill for this kind (`forgecommand skill edit <skill id> --adapter-kind <kind> --plan`, repeating the option for each kind, then `--confirm`), or empty the list with `--adapter-kind none` if it works with any agent tool, or run the step with an agent tool it is declared for, or take it away (`forgecommand skill unassign <skill id> --to <target>`). Then retry the task. |
| "No format adapter can prepare this skill for the agent tool this step uses." (and, when an adapter refused the package, its reason, which names the adapter and its version) | There is no adapter for this kind of agent tool, or the adapter's output broke a rule (for example it changed a script or another non-Markdown file, dropped `SKILL.md`, or exceeded a size limit). The audit record's kind is `adapter`. | Read the reason. Change the package so the adapter accepts it (`forgecommand skill edit <skill id> --package <folder>`, after disabling the skill if it is enabled), or declare it for a kind that has an adapter. Then retry. A step prepared before this release has no adapter record, and a step whose adapter or package no longer produces what it was prepared with, are also stopped with this cause; a retry prepares it again. (A stored package that fails its digest check is the earlier cause, "missing or damaged".) |

The first time a skill is needed after this release, it is checked again once (the version of the checks is now 2), so a step may take slightly longer to start and `forgecommand skill inspect` shows "not checked yet" until then. That is expected and needs no action.

## Approved skill scripts (FC-23.1)

List what is approved, and its status, with `forgecommand skill commands` (add a skill id to narrow it). `active` means the approval names the skill's current package; `stale: the package changed` means the package was replaced after the approval, so the approval is kept but never applied. To restore a script after replacing its package, approve it again from the new package, then revoke the stale approval. Do either on the Skills and Tools page, where a project's skill needs the edit level on that project and approving asks for your password or authenticator code, or at the workstation with `forgecommand skill approve-command` and `forgecommand skill revoke-command SKILL ID`. The [guide](../guides/approve-a-script.md#approve-at-the-command-line) has the whole path.

When an agent asks to run a script and the controller refuses, the request is recorded as a persisted denial (in the approval ledger, with the reason below, in the form "terminal command denied by controller policy: ..."), nothing runs, and the agent's request is answered as denied. The reasons, and what to do:

| The reason says | What it means | What to do |
|---|---|---|
| "is not an approved skill command for this step: that script is not approved for a skill assigned to this step" | The script is not in the commands frozen into this attempt: not approved, approved for another package (stale), the skill was not allowed for this step, or the approval was revoked before this attempt was created. | `forgecommand skill commands SKILL`, then approve again if that is intended, and retry the step. |
| "its arguments match none of the argument shapes approved for that script" | The agent typed arguments outside every approved shape. | Change the shapes (revoke, then approve again with the shapes you want) or tell the agent the shape (the prompt already lists them). |
| "terminal arguments contain unsupported shell syntax" | A refused character (`;`, `&`, `|`, `<`, `>`, a backquote, `$`, a backslash or a line break) was in the command. | None: it is never allowed. |
| "The controller's stored copy of this skill script is missing or damaged" | The skill store could not be read or the package is damaged. | Check `<runtime>/skills/` (mode 0700, owned by the controller's user), restore the package from your backup, and retry. |
| "This skill command is no longer approved" or "could not read its current settings" | The approval was revoked (or its skill removed or its package replaced) after the attempt was created, or the controller could not confirm it. A revocation applies to the next request even in a running attempt. | Nothing, if you revoked it on purpose; otherwise approve again. |
| "...is not the script that was approved" | The stored script does not have the digest the approval froze. | Approve the current script again, on the Skills and Tools page or at the workstation with `forgecommand skill approve-command`. |
| "this runtime does not run approved skill commands" | The step runs on a runtime that cannot enforce approvals (a worker's own ledger or the pod-only runtime). | Run the step on this machine's agent runtime, or do without the script. |

The controller's temporary copy of a script is removed after each command, including after a failure, a timeout or a stop; a copy left by a supervisor that was killed in the middle of a command goes when the controller removes that attempt's runtime folder, as it does for every finished attempt.

## Adapted skill variants (FC-24)

An agent can adapt a skill for another kind of agent tool, and a person adopts the result. `forgecommand skill variants` lists every adopted variant with its status; add a skill id to narrow it. `active` means a step for that kind of agent tool is given the variant (while the skill is allowed for it). A variant that is not active is **stale**, is kept and shown, and is never placed; the format adapter's own output is placed instead, exactly as if there were no variant.

| The status says | What it means | What to do |
|---|---|---|
| `stale: the skill's package changed` | The skill's package was replaced after the variant was made (disable, swap the package, enable). | Nothing is broken: steps are given the new package as the adapter prepares it. To have a variant for the new package, ask for one (`forgecommand skill adapt SKILL --kind KIND --project REPOSITORY`), approve the task, and adopt it; revoke the stale one if you do not want it listed. |
| `stale: the format adapter changed` | The adapter for that kind has a new version (or another id), so the variant is not the adapter's output family any more. | The same: adopt a new variant, or leave it. A stale variant never blocks a step. |
| `stale: the skill is not registered` | The skill was removed from the registry. | Revoke the variant (`forgecommand skill revoke-variant SKILL VARIANT-ID`), or register the skill again with the same package. |

A step is **BLOCKED** by a variant in one case. Its cause begins "assigned capability unavailable: <skill id>" and says "The derived variant <id> of this skill for this agent tool cannot be placed" (the audit record's kind is `adapter`), or "Its derived variant's stored package is missing or damaged" (kind `package`). The controller checks the variant rule against the source again every time it prepares a step, so this happens only if the skill store was damaged or tampered with. Revoke the variant (`forgecommand skill revoke-variant SKILL VARIANT-ID`) to use the skill as its adapter prepares it, restore the store from your backup, then retry the task.

When an adoption is refused, the words say what failed and what to do, and nothing is stored. The common causes:

| The refusal says | What it means | What to do |
|---|---|---|
| "The task <id> has not been approved." | No person has approved the task since it reached its decision. | Look at the result and approve it (`forgecommand task approve TASK`, or `changeset approve` for a step of a set), then adopt. |
| "The approval of the task <id> was not recorded as a person's decision" | The approval was made by automation, or it is not in the intent ledger as a person's. | A person must approve the task. |
| "is not the candidate the controller verified" or "finished its latest attempt after the approval was recorded" | The commit a person approved is not the one the controller verified, or the work changed after the approval. | Approve the task's current result again. |
| "was not limited to the folder skill-variants/<skill>/<kind>/" | The task could write somewhere else. Any task a person approved qualifies if every write scope lies inside that folder, whoever made it. | Ask for the variant with `forgecommand skill adapt SKILL --kind KIND --project REPOSITORY`. |
| "The format adapter changed since the task" | The adapter that prepared the skill for the task is not the one registered for that kind now. | Adapt it again with `forgecommand skill adapt`. |
| "was not given the skill <id> as a reference" or "changed since the task was given it" | The agent did not see the skill, or the skill's package changed after the task. | Allow the skill for the project and ask again. |
| "breaks the variant rule" | A file that is not Markdown differs from the source, was added or was left out, or `SKILL.md` is missing. | Ask for the variant again; only Markdown (`*.md`) may differ. |
| "already has a variant for <kind>" | One variant for each skill package, agent tool kind and adapter version. | Revoke the existing one first, then adopt the new one. |
| "needs the approve level on the project of the task" | Adopting needs approve on the task's project as well as the rights of the skill. | Ask the project's owner or an administrator. |

`forgecommand skill adapt` works through the running controller (its local control socket) in two steps: `--plan` prints the plan and a digest, `--confirm DIGEST` starts exactly that plan. A plan is held for 15 minutes and a restart forgets it; "No plan is held for that digest" means plan again. The plan is refused if it could write outside the variant folder or if the skill, its assignments or its variants changed since. With no controller running it plans in its own process under the controller lock, as `forgecommand run` does. `--show-objective` prints the objective and the write scope. Roll back an adoption with `forgecommand skill revoke-variant`, or restore an earlier settings export (see [Upgrade and rollback](../guides/install.md#upgrade-later)).

## Skills the agents propose (FC-25)

ForgeCommand can suggest a skill for work that repeats, ask an agent to draft it and let a person promote it. The whole path is in the guide: [Skills the agents propose](../guides/skills.md#skills-the-agents-propose). Every step only reads or records a person's decision; nothing here enables or assigns a skill, and nothing starts without a confirmation.

`forgecommand skill suggest --project team/example-service --since 30d --min 3` only reads (the controller's own records of tasks and checks; never request texts, no model). If it prints nothing, no work repeated often enough in the window: try `--since 90d` or `--min 2`. An answer with `"truncated": true` was cut at a table limit or at 100 suggestions; narrow it with `--project` or `--since`. A suggestion that spans a project you may not read is not shown to you at all.

| The words say | What it means | What to do |
|---|---|---|
| "The window is a number of days from 1 to 90" or "The smallest number of repeats is a whole number from 2 to 20" | A bad `--since` or `--min`. | Use for example `--since 30d --min 3`. |
| "There is already a skill called <id>, so a draft cannot use that id" | The new skill id is registered. A new version is a new candidate under a new id. | Draft it under another id. To replace the package of the skill itself, use `forgecommand skill edit changelog-style --package skills/changelog-style` (disable it first). |
| "is not a skill id" | The id is not 1 to 48 lowercase letters, digits or hyphens starting with a letter or digit. | Use a plain id such as `changelog-style`. |
| "There is no suggestion <id> that you may see" | `--from` names a suggestion that is older than 90 days, is no longer repeated, or is not one you may see. | List them again with `forgecommand skill suggest`. |
| "The plan lets a step write outside skill-candidates/<id>/" | The planner's plan could write somewhere else, so it was not kept or started. | Plan it again; nothing was started. |
| "No plan is held for that digest" | The plan was already started, it expired (15 minutes), or the controller restarted. | Plan it again with `--plan`. |
| "was not limited to the folder skill-candidates/<id>/" | The task could write somewhere else, so it cannot be promoted. | Ask for the draft with `forgecommand skill draft --id changelog-style --project team/example-service`. |
| "has not been approved", "was not recorded as a person's decision", "is not the candidate the controller verified", "finished its latest attempt after the approval was recorded" | The same approval rules as for a variant: a person must approve the task's current verified result. | Approve it (`forgecommand task approve task-example`), then promote. |
| "is not a Markdown file" or "breaks the candidate rule" | A file outside `fixtures/` is not Markdown (a script, a data file, a text file). A candidate is an instruction package: no scripts, programs or tools can arrive by promotion. | Ask for the draft again; put a procedure in the project's repository as a script or a check. |
| "has no readable front matter", "has no name", "has no description" | `SKILL.md` must start with front matter holding a `name` and a `description`. | Ask for the draft again with both. |
| "A fixture of the candidate cannot be used" | A fixture under `fixtures/` does not parse. | Ask for the draft again with a corrected fixture, or without fixtures. |
| "There is already a skill called <id>." when promoting | The id was registered after the draft was planned. | Draft the new version under another id. |
| "Promoting a candidate skill needs the approve level on the project of the task" | Promoting needs approve on the task's project as well as edit on it. | Ask the project's owner or an administrator. |
| "was created by an agent, so it is enabled only when a current fixture run of its package passes" | An agent-created skill has no current passing fixture run. | Run its fixtures (`forgecommand skill fixture-run changelog-style --endpoint local-example --reason "Check the new skill"`), or ask an administrator to enable it with `--override-reason`. |
| "Only an administrator can enable the agent-created skill" | A person who is not an administrator gave an override reason. | Run the fixtures, or ask an administrator. |
| "The override reason is text of 10 to 300 characters" or "looks like it holds a secret" | The reason is too short, too long, or looks like a secret. | Give the reason in plain words. |
| "The override is only for an agent-created skill" | The skill was imported, so it needs no fixture evidence. | Enable it without `--override-reason`. |

Rollback and versions use the existing mechanisms only (see the guide: [Ownership, versions and rollback](../guides/skills.md#skills-the-agents-propose)). To stop using a promoted skill at once, disable it (`forgecommand skill disable changelog-style`).

## Skill fixture checks (FC-23.3)

A skill package may carry fixtures. `forgecommand skill fixtures SKILL` lists them with the latest results for each kind of agent tool, whether each evidence file still verifies, and whether two kinds agree; it only reads. `forgecommand skill fixture-run SKILL --endpoint ENDPOINT-ID --reason TEXT [--fixture NAME] [--timeout SECONDS]` runs them. The format, the worked example and the meaning of the results are in the guide: [Check a skill with fixtures](../guides/skills.md#check-a-skill-with-fixtures).

A run is a live use of the agent runtime and its model endpoint. Run it deliberately, as the administrator at the controller's own command line, while the endpoint is free of real work. It starts nothing in the live root: it builds a throwaway root under `<runtime>/skill-fixtures/<run-id>/`, removes it when the case ends (the evidence file stays), and keeps one row in the database for each fixture.

| The command says | What it means | What to do |
|---|---|---|
| Exit 0, result `PASS` | The controller reached its gate on verified work that satisfies the fixture, with the skill placed. | Nothing. It is evidence, and changes no status or permission. |
| Exit 1, result `FAIL` | The controller judged the work and it does not satisfy the fixture. | Read `case.content_failures` and `case.verified_changed_files` in the evidence file named in the output. |
| Exit 1, result `ERROR`, "the skill was not placed" | Nothing was tested. | Read `case.skill_placement` in the evidence file, run `forgecommand skill validate SKILL --plan`, then run again. |
| Exit 1, result `ERROR`, "timed out after N s" | The agent did not finish. The task was canceled and the throwaway root removed. | Check the endpoint, then run again with a larger `--timeout`. |
| A refusal with `Next:` words | A precondition failed before anything was built. Nothing was recorded. | Do what it says. The refusals are listed in [administer from the command line](../guides/administer-from-the-cli.md). |

A run that is interrupted (Ctrl-C or SIGTERM) cancels its task and removes its runner directories, and records nothing. A run also sweeps the leftover runner directories of earlier killed or abandoned runs, as a qualification run does. A throwaway world is left in place only when a runner may still exist; remove that run's `work` folder by hand once `forgecommand runners` shows no runner for it.

## Inspect state

```bash
TASK_ID='CHANGE_ME'
PLAN_ID='CHANGE_ME'
forgecommand task list
forgecommand task show "$TASK_ID"
forgecommand objective list
forgecommand objective show "$PLAN_ID"
forgecommand objective review-bundle "$PLAN_ID"
forgecommand workers list
forgecommand blockers
forgecommand events
forgecommand metrics
forgecommand explain
```

The dashboard, Command-Line Interface (CLI), and Application Programming Interface (API) are projections of the same SQLite truth. None may infer acceptance from worker or OMP completion.

## Stop and recover

- `pause` stops new scheduling decisions.
- `workers drain` prevents new worker assignment (`workers resume` allows it again).
- `task cancel TASK_ID --reason "why"` cancels one task while preserving relevant evidence; a person gives the reason (a terminal asks when it is left out).
- `task hold TASK_ID` stops new steps of one task from starting (the running step finishes; add `--interrupt` to stop it now and keep its partial work), and `task release-hold TASK_ID` lets it start again. A high-risk plan that a plan template confirmed holds all its tasks, and `task release-hold` refuses that hold. An administrator runs `plan release-hold PLAN_ID --reason "why"`, which prints the held tasks and the exact command, then runs it again with `--confirm DIGEST` to release the plan. A person who confirms a corrected plan for one of those tasks also lifts its hold; a plan template or an automation never does.
- `changeset stop SET_ID` stops every unfinished step of a set of work across a group. It needs a reason (`--reason "why"`, 1 to 500 characters; a terminal asks for it when left out, a script without it is refused with `CHANGESET_REASON_REQUIRED`). In a terminal it lists the steps and asks `y/N`; for a script use `--plan` to print the steps and a digest, then `--confirm DIGEST --reason "why"`.
- `requests direction REQUEST_ID --text "..."` adds a direction to a request whose work is in progress.
- `emergency-stop` is the strongest persistent stop.

```bash
BACKUP_PATH='/absolute/path/CHANGE_ME/controller-backup.sqlite3'
forgecommand emergency-stop
forgecommand recover
forgecommand backup "$BACKUP_PATH"
forgecommand clear-emergency-stop --reason "state reconciled and verified backup created"
```

Do not clear an emergency stop until the discrepancy is understood. Do not delete preserved worktrees or edit SQLite manually.

## Model and Fleet operation

Any subset of configured local model endpoints may be offline. The controller selects only healthy, fresh, qualified capabilities.

Model-server health on the Status page and in `/api/v1/health-summary` judges only the endpoints of the **active Fleet**.
Other configured endpoints are listed under "Not in the active Fleet" with their state and never raise a warning; an
endpoint that is no longer in `controller.json` is not shown at all (its capability row stays in the database, unavailable, as history); with no
active Fleet every configured endpoint is judged and the row says there is no active Fleet.

The utility model is an optional extra and is off by default; no address is assumed. To use one, `inference_utility_enabled` must be true and `inference_utility_url` must name a loopback or declared private address. Set them with `forgecommand setup setting inference_utility_url --set URL` and `forgecommand setup setting inference_utility_enabled --set true` (each prints a plan and a digest; run it again with `--confirm DIGEST`), or on the Admin page's Settings card. `setup setting inference_utility_url --clear` removes the address. A change takes effect for new work, with no restart. `doctor` then checks it; with none configured it
reports `no utility model is configured (optional)` and that is not a problem. A value already stored under the utility-address key of the older
configuration format still works. A configuration that sets `inference_utility_enabled: true` without an address is refused with a message that says so.

Host memory on the Status page and in `/api/v1/host` shows `headroom_bytes` next to the kernel's `available_bytes`. A model server that pins
its weights for the GPU keeps that memory from ever being given back, yet the kernel still counts part of it as available. Where the GPU
driver reports the host memory it has mapped for the GPU (`gpu_mapped_bytes`), the headroom subtracts it, the memory state is judged on the
headroom, and the Status row says plainly that a model server is holding memory. Trust the headroom, especially before loading a second model
beside a running one. Where no driver reports it, headroom equals available memory and nothing is said. Some of the mapped memory may already be outside the kernel's figure, so headroom can understate the free memory but never overstates it.

The local fallback for planning and review is optional. When no local endpoint is configured for it, `doctor` says so
(`inference.local_fallback`, informational) and requests are planned and reviewed by the primary planner as before; if that is
unavailable, planning stops with "No local fallback model is configured for planning ..." and review waits for a person, instead
of falling back to a model.

Endpoint tiers are **basic < standard < advanced** (`capability_tier` in `controller.json`; see the user guide). A file
that still uses the old words keeps working: `doctor` reports `config.tier_names` in plain English and the upgrade (schema
44) renames the tier column of the capability registry. Fleet manifests and qualification records written under the old
words are immutable and stay valid, so the rename needs no requalification; new manifests and records are written with the
new words.

```bash
QUALIFICATION_RECORD_ID='CHANGE_ME'
forgecommand fleet list
forgecommand fleet status
forgecommand qualification status --record-id "$QUALIFICATION_RECORD_ID"
forgecommand capabilities
# the model-list address of each of your own model servers, for example:
curl --fail --silent http://127.0.0.1:PORT/v1/models
```

Only one qualification run per endpoint can be active at a time (F-042). A second run, including one started by
`model change` or `model rollback`, is refused with `QUALIFICATION_ALREADY_RUNNING`, naming the running process
and when it started; wait for it, or stop it with `kill PID` (it records nothing until it finishes). The lock is
`.runtime/qualification/ENDPOINT.lock` under the controller root and is released automatically when its process
ends. Run long operations over SSH inside a terminal multiplexer or as a background job, so a disconnect does not leave a run waiting unseen.

Every confirmation question discards anything typed or pasted before it appeared (F-043): answer only after the
question is shown.

Requalify an endpoint before its evidence expires (the status becomes `DEGRADED` about a week earlier):

```bash
forgecommand qualification run --endpoint model-server-1 \
  --service-unit example-model-server.service \
  --actor NAME --reason "scheduled requalification"
```

The run records its result and prints the commands to finish: one `fleet confirm-activation` per confirmation the plan needs (a `PROFILE_CHANGE` confirmation is added when the deployment profile changes) and `fleet activate`. Review the plan, then run them yourself, in order. Qualification never activates a Fleet on its own.

To do it in one step from a terminal, add `--activate`. If the run passes every role the Fleet requires, it prints a short summary (Fleet, endpoint, roles, when the qualification expires, and whether the deployment profile changes) and asks `Activate Fleet <id> now? [y/N]`. Only `y` or `yes` activates; anything else leaves the controller unchanged and the printed commands available. A deployment-profile change asks a second, separate question naming the old and new profile. The confirmations and activation use the same controller operations as the printed commands, with the plan digest read from the private plan file the run just wrote; the controller still re-verifies the plan and its current state. Activation does not change the pause or drain switches. `--activate` needs an interactive terminal and is refused before the suite runs otherwise. The exit status is non-zero when the suite fails or the activation is refused, and zero when the Fleet is activated or you decline.

While it runs, `qualification run` (and `qualification requalify-fleet`) print one plain line per check to the terminal as it starts and as it finishes (F-055), for example `Checking the model list…`, `model list: ok (0.1 s)`, `implementation: running…`, `implementation: passed (56 s)` or `implementation: failed (REASON)`. A run takes several minutes, so a quiet terminal no longer means it has hung. The lines go to stderr and only on an interactive terminal; nothing is printed with `--json` or `FORGECOMMAND_OUTPUT=json` or when the output is piped, and the final result is unchanged.

If the model server refuses or resets the connection, or does not answer in time (for example because it is restarting), the model-list and completion checks try again every 5 seconds for up to 2 minutes before they fail (F-050). A run that waited says so (`the model server was not answering (restarting?); waited 40 s, then it answered`) and the wait is recorded in the run's evidence. If the server never answers, the run fails with `the model server did not answer for 2 minutes; check that it is running: systemctl --user status example-model-server.service` (the real unit, from the run's `--service-unit` or `qualification_service_units`). A server that answers with the wrong model or bad data still fails at once.

Endpoint import, qualification, Fleet planning, confirmation, and activation are separate actions. A service restart and a Fleet activation each require their own operator confirmation. Never change a model service while it owns active work.

A conservative installation allows one worker and one inference slot (`forgecommand setup setting inference_slots --set N`, 1 to 64, or the Admin **Settings** card **Model requests at the same time** changes the slots). The primary local model is the usual complex executor; a smaller local model is a routine executor only while it is qualified; a larger model is an optional advisor and is often kept offline. Current limitations are recorded in [validation](../validation.md).

## Requalify from the dashboard (Stage 16f)

The qualification notice can be renewed from the dashboard when it is an expiry or a controller upgrade
([fleet qualification guide](../guides/fleet-qualification.md)). For an operator:

- **Setup.** Run `forgecommand setup endpoint telemetry ENDPOINT_ID --machine MACHINE_ID --service SERVICE --plan`, then the same command with `--confirm DIGEST` (or add `--local` for a server on this machine). `SERVICE` is the systemd unit that serves the model server. Without it the dashboard says why there is no button. Give each device that may use the
  button the permission: new `--preset dashboard-actions` tokens carry `fleet:requalify`; for tokens issued earlier run
  `forgecommand token grant TOKEN_ID --scope fleet:requalify` (workstation only; it asks `y/N` and is audited).
- **What runs.** One job at a time, owned by the running controller service and recorded in `fleet_requalify_jobs` (schema 45).
  It sets `paused` and `workers_drain` (recording what they were), waits for running workers (6 hours at most, never stopping
  them), runs the QUICK suite against each active-Fleet endpoint through the same code and per-endpoint lock as `qualification
  run`, then waits up to 2 hours for a person to confirm the activation. Every other exit restores the switches it turned on.
- **Refusals.** A second job, a command-line `qualification run` holding an endpoint (the message names its process), an upgrade
  or restore holding the controller lock, and the emergency stop all refuse the job before anything is paused.
- **Restart.** A controller restart ends a running job as INTERRUPTED, restores dispatch from the record and leaves the Fleet
  unchanged; running work is untouched. The Status page shows the last job for a day.
- **Audit and timeline.** `FLEET_REQUALIFY_STARTED`, `_READY`, `_ACTIVATED`, `_DECLINED`, `_CANCEL_REQUESTED`, `_CANCELED`, `_FAILED`
  and `_INTERRUPTED` appear in the audit trail and the Status page's Recent events (the Fleet and Cancellations kinds); a scope grant
  appears as `OPERATOR_TOKEN_SCOPE_GRANTED`.
- **At the workstation.** `forgecommand qualification requalify-fleet --actor NAME --reason TEXT` runs the same job in a terminal and
  asks `Activate Fleet NAME now? [y/N]`. It is the way to finish an activation that needs a deployment-profile or plain-HTTP
  confirmation (the dashboard sends those here).
- **If dispatch stays paused.** The Safety bar's Resume and Resume workers buttons (or `forgecommand resume` and `forgecommand workers resume`) undo it by hand; the job's final message says so if it could not restore the switches itself.

## Upgrades and the qualification suite version (F-075)

Every upgrade changes the controller build, and a qualification belongs to one build, so after an upgrade the active Fleet's models are qualified again (the dashboard button, `forgecommand qualification requalify-fleet`, or `forgecommand qualification run --activate`). The built-in suite has a version, and a release can run more than one:

- **The active Fleet keeps its suite version.** The Fleet manifest names the suite version it requires (`forgecommand-quick/2`, for example). Requalifying after an upgrade qualifies against the version the manifest requires, as long as this release runs that version; the new records say that version, and dispatch is allowed again exactly as before. Nothing changes the manifest.
- **Moving to the newer suite is drafting the next Fleet version.** A new `forgecommand fleet draft` always requires the release's current suite version (version 5 only changes the wording of failure reasons; version 4 adds the picture case for a local model that reads pictures; version 3 adds the planner, reviewer and approval recommender job roles). Draft it, import it, qualify it and activate it as for any new Fleet version. Nothing forces this: while the active Fleet requires an older version this release still runs, `status` and `doctor` show a plain note (not a warning) saying that a newer suite exists and how to move to it.
- **A version this release cannot run fails closed.** If the manifest requires a version that this release does not have, the run and the dashboard button say so in words (the manifest requires `forgecommand-quick/N`, this release cannot run it) and name the command to draft the next Fleet version; the models are not qualified and the dashboard offers no button. Job roles exist only from suite version 3, so a version 2 manifest that asks for one is refused the same way.

## Go back to the previous activation (agent tool rollback)

If the active Fleet's newest activation is not working out, `agent-tool rollback` plans going back to the activation before it, using the qualification records that activation was made with. It never skips the usual checks: those records must still pass the same check as any activation (they match this controller build, name an agent tool, and the stored copy of that tool is intact and unchanged). If any of them no longer does, it says requalification is needed, names the command, and activates nothing.

```bash
forgecommand agent-tool rollback --plan --confirm-id CONFIRM_ONE --json > rollback-plan.json
forgecommand fleet confirm-activation --plan rollback-plan.json --confirmation-id CONFIRM_ONE \
  --confirmation-type FLEET_ACTIVATION --expires-at TIME --actor NAME --reason "Confirm the rollback"
forgecommand agent-tool rollback --confirm PLAN_DIGEST --plan-file rollback-plan.json --event-id ROLLBACK_EVENT \
  --actor NAME --reason "Go back to the previous activation"
```

`--plan` changes nothing. With `--json`, the first command saves the plan in `rollback-plan.json` as JSON, which the other two commands read; the `plan_digest` value in that file is the value to give `--confirm`. The command also prints a note that says how many confirmations the activation needs (name one `--confirm-id` for each), and it exits with status 4 because the plan still waits for confirmation. The note names each type to confirm: `FLEET_ACTIVATION`, as in the example, and also `PROFILE_CHANGE` or `LAN_HTTP_DATA_BOUNDARY` when the plan needs them; give each its own `--confirm-id` when planning and its own `fleet confirm-activation`. `--confirm PLAN_DIGEST` activates only the plan in `--plan-file` whose digest is exactly that one, so you name the plan you reviewed; a different digest is refused and nothing is changed. It appends one new activation, recorded like any other, after the same confirmations; the earlier activations stay in the history. It is refused when the Fleet is not active, when it was activated only once, or when the plan is no longer the current one. `forgecommand agent-tool status` shows which agent tools are qualified now and whether each stored copy is intact.

## Qualify a new agent tool

When the configured agent tool is a new one (`forgecommand agent-tool status` shows it as available, not qualified), `agent-tool qualify` requalifies the active Fleet with it. It starts the same requalification job as the dashboard button, so new work is paused while the models are checked one at a time and running work is never stopped. This works even when every model already holds a valid qualification. If the configured tool is the one the Fleet is already qualified with, the command refuses (`AGENT_TOOL_ALREADY_QUALIFIED`) before anything is paused: there is nothing to qualify.

```bash
forgecommand agent-tool qualify
forgecommand agent-tool qualify --sha256 STORED_SHA256 --actor NAME --reason "Qualify the stored copy"
forgecommand agent-tool qualify --machine example-machine --sha256 SHA256 --version example-agent/1.0
```

- Without `--sha256`, the configured tool is copied into ForgeCommand's own store first, and that stored copy is what is qualified. This is decided before any case runs: the job records the exact tool (adapter, version, SHA-256) it will use for each model, and the command prints it.
- With `--sha256`, the tool is named exactly. On this machine (`--machine controller`, the default) it must already be in the store and unchanged; its version is read from the store, and a missing or changed copy is refused before anything is paused or run (`AGENT_TOOL_COPY_MISSING`, `AGENT_TOOL_COPY_CHANGED`). For a worker machine (`--machine ID`, as named in `qualification_service_units`), `--version` is required: that machine's cases are told to run exactly that tool, its worker copies it from its own source only if the bytes match, and a case whose machine reports another tool is recorded as a failure.
- The command ends when the job is ready (`READY_TO_ACTIVATE`) and exits non-zero otherwise. It never switches the tool: a person's yes (`agent-tool activate`, below, or the dashboard's Fleet requalification notice, 'Activate') activates the new snapshot, and until then the active Fleet and its agent tool are unchanged. A failed, canceled, declined or interrupted job changes nothing either. To undo an activation, use `agent-tool rollback`.

### Activate a qualified agent tool

`agent-tool activate JOB_ID` is the yes or no for a job that `agent-tool qualify` left ready. It is the dashboard's 'Activate' decision, taken at a terminal, and it needs one: a pipe or a script is refused (`ACTIVATE_NEEDS_TERMINAL`) and nothing is activated. Use the job ID that `agent-tool qualify` printed.

```bash
forgecommand agent-tool activate JOB_ID
```

It shows what passed (each model and its roles, and the candidate agent tool for each, in the same form as `agent-tool qualify`) and when the results expire, then asks `Activate Fleet <id> with this agent tool now? [y/N]`.

- Yes activates the exact results it showed, through the same checks as the dashboard, and prints `ACTIVATED`.
- No or an empty answer changes nothing. Ctrl-C at the question also changes nothing, and is reported as stopped before an answer. The job stays ready until it expires (two hours after it became ready); the dashboard or this command can still decide before then. Declining does not cancel it.
- A job that does not exist, is not ready (already decided, expired, failed or still running), or needs a confirmation that is given at the workstation is refused in words, and nothing is activated.
- The activation is recorded as the account that owns the controller's state folder (`local-uid-<uid>`). `--actor` adds only a label, kept in a separate audit entry. `--json` prints the result as JSON.

## Change a model

After updating a model server (new model, version, or configuration), observe the change, update the endpoint configuration, import the next Fleet version, requalify, and activate:

```bash
forgecommand model observe --endpoint model-server-1
forgecommand model change --endpoint model-server-1 \
  --actor NAME --reason "Updated the model server"
# Follow the prompts to review, apply, requalify, and activate.
```

A deployment profile in `config/deployment-profiles/` that pins the changed endpoint's model identity (the deployment profile setup writes does) is part of the
same plan: the plan lists it, backs it up first, updates only the identity fields it pins after `controller.json` is replaced, and
`model rollback` restores it from the verified backup. A profile edited after the plan was made stops the change before anything is written
(`PROFILE_CHANGED`); make a new plan. Profiles that do not name the endpoint are never touched.

Non-interactive workflow (no terminal available):

```bash
forgecommand model change --endpoint model-server-1 \
  --actor NAME --reason "Updated the model server" \
  --plan-only
forgecommand model apply --plan PATH_FROM_OUTPUT \
  --confirm DIGEST_FROM_OUTPUT \
  --actor NAME --reason "Applied the reviewed plan"
```

The `model` commands never edit or restart a model server. You change the server first; ForgeCommand observes it and records the change with one y/N confirmation at each step.

For details, see [Change a model](../guides/model-server-changes.md#change-a-model).

## Adding the answer role

The dashboard answers plain questions with a model through the `answer` role. The role has no tools, no
files and no repository, and it is qualified like every other role: until an endpoint declares it and
holds a current qualification for it in the active Fleet, a question is not answered. The page says so
in words ("No model endpoint is set up to answer questions ..." or "... holds a valid qualification for
the 'answer' role ...") and the request can still be planned as work.

When several endpoints declare the `answer` role, the cheapest is tried first (lowest `cost_rank`, then endpoint id, never the
order of the file). The first one that holds a current qualification for the role answers; an unqualified cheaper endpoint
simply falls back to the next, and the message names the reason for each if none can.

Do these steps in order. Nothing here restarts or edits a model server, and each activation is your own confirmation.

1. To change the roles of a model server that is already set up, use `forgecommand setup endpoint roles ENDPOINT_ID --role ROLE ... --plan` (then `--confirm DIGEST`). Or add a new endpoint for the server with the role declared, planning first and then confirming with the digest the plan printed (the options are in `forgecommand setup endpoint add --help`):

   ```bash
   forgecommand setup endpoint add model-server-2 --url http://127.0.0.1:8001/v1 --context-capacity 65536 \
     --max-output-tokens 8192 --developer-role yes --role answer --plan
   ```

   Planning never asks for this role, so existing work is unaffected.
2. Draft the next Fleet version from the changed configuration, import it, and use the next free name
   (`forgecommand fleet check-id example-fleet` suggests one). Use the deployment profile of the active Fleet
   (`forgecommand fleet status` shows it):

   ```bash
   forgecommand fleet check-id example-fleet
   forgecommand fleet draft --fleet-id example-fleet-001 \
     --deployment-profile-id forgecommand-workstation \
     --endpoint model-server-2 > example-fleet-001.json
   forgecommand fleet import --manifest example-fleet-001.json \
     --actor NAME --reason "Add the answer role"
   ```

   The draft lists every role the endpoint declares and requires the built-in suite for each, including `answer`.
3. Restart the service while it is idle (paused, drained, no active workers) so the running controller reads
   the new roles: `systemctl --user restart forgecommand-workstation.service`. Confirm it yourself; never
   restart while work is active.
4. Qualify the endpoint against the new Fleet. A Fleet can be activated only when every role it requires
   has a passing record, so run all roles:

   ```bash
   forgecommand qualification run --endpoint model-server-2 \
     --fleet-id example-fleet-001 \
     --service-unit example-model-server.service \
     --actor NAME --reason "Qualify the answer role"
   ```

   The `answer` case asks the real endpoint, with the same instructions the product uses and no tools, a
   factual question with a known answer and a request to act (delete files) that it must decline in words.
   Both replies must be non-empty, bounded in length, and free of any tool use. Nothing is created and no
   task is involved. To try only this case first, add `--roles answer`; that run records a result for the
   role but cannot activate the Fleet on its own.
5. Review the printed activation plan, then run the printed `fleet confirm-activation` and `fleet activate`
   commands in order (or add `--activate` in step 4 from a terminal). Activation leaves the pause and drain switches as they are.
6. Check it: `forgecommand fleet status` lists `answer` as available for the endpoint, and a question typed
   on the dashboard is answered.

The role is requalified with the rest of the endpoint (30 days by default). When the qualification expires
or the controller is upgraded, questions stop being answered until you requalify, exactly like other roles.

## Setting workspace_root

A request may create a brand-new project. Projects are created only inside one folder, `workspace_root`,
and only when the person confirms the plan. Change the folder with `forgecommand setup setting workspace_root --set FOLDER` (or `--clear` for the default), or on the Admin **Settings** card, **Folder for new projects**. Change the profile with `forgecommand setup setting workspace_policy_profile --set NAME`. Each command shows the change and a digest first; run it again with `--confirm DIGEST` to make it. No file is edited by hand.

- `workspace_root` defaults to `~/dev/projects` when absent. It must be an absolute path (or start with
  `~/`) and a dedicated folder: not `/`, not your home folder, and not the controller root or a parent or
  child of it. ForgeCommand creates the folder itself if it is missing.
- `workspace_policy_profile` is the operating-policy profile new projects are registered with (default
  `personal_private`). It must be defined in the controller's policies; otherwise creating a project is
  refused with the reason.
- A new project is a direct child folder named `[a-z0-9][a-z0-9-]{0,62}`. Confirming creates it, starts a
  local repository with one empty commit on `main`, writes the registry entry (repository id `local/NAME`,
  no remote) and registers it with the running controller at once. Nothing is pushed or published, and a
  remote is never set up by ForgeCommand.
- A change to `workspace_root` applies at the controller's next dispatch cycle once no worker is running,
  with no restart. The registry file is rewritten immediately when a project is created, so no restart is needed for the new project.

If something goes wrong, the page or the intent result says why in words:

| What you see | Why | What to do |
|---|---|---|
| "... already exists, and ForgeCommand never uses or overwrites an existing folder" | The folder or repository id is taken. | Choose another name, or register that folder yourself with its own repository id and name it. |
| "A new project's folder name must be lowercase letters, digits and hyphens ..." | The name has a slash, dot, capital, or is too long. | Use a name such as `my-notes`. |
| "... would not be directly inside the projects folder ..." | The path would leave `workspace_root`. | Nothing was created; fix the name. |
| `workspace_root ... must be a dedicated projects folder` (controller will not load the setting) | The configured folder is `/`, your home folder, or the controller root or its parent or child. | Point it at a dedicated folder such as `~/dev/projects` with `forgecommand setup setting workspace_root --set FOLDER`. |
| "... operating-policy profile ... which this controller does not define" | `workspace_policy_profile` is not one of the controller's policy profiles. | Set it to a defined profile (`forgecommand policy show`). |
| "The new project's first commit is not the one the plan was made against" | Git on this machine changed between planning and confirming. | Nothing is registered; describe the request again. |
| "No model endpoint is set up to answer questions" / "... holds a valid qualification for the 'answer' role" | The `answer` role is missing, unqualified, expired, or from an earlier release. | Follow [Adding the answer role](#adding-the-answer-role); meanwhile plan the request as work. |

## Changed candidates and publication

In SHADOW mode, verified changed work stops at a human approval boundary. The controller can prepare a publication intent but never runs `git push`.

In SHADOW mode a person's approval is recorded and the task stays where it is: nothing is merged. A task with a recorded approval is settled for `forgecommand attention`, `forgecommand status` and the dashboard Status page; it no longer counts as waiting for a decision (`forgecommand task list` and `blockers` mark it "approved", and the dashboard lists it as healthy with `approval_recorded`), and a new entry into a decision state needs a new decision. `forgecommand task show` for such a task says who approved it and when, names the attempt's branch and commit, and gives the exact commands to look at the change and to take it (`git -C <checkout> log -p <base>..<branch>` and `git -C <checkout> merge --ff-only <branch>`), using the repository's registered local checkout. Taking the change is your own action; the controller does not do it.

An objective follows the same rule. While a step waits for a decision, `forgecommand objective show` and `objective list` report `APPROVAL_REQUIRED`; once every such step has a recorded
approval (and the rest are accepted or ready for manual publication) they report `APPROVED_NOT_MERGED` (approved; SHADOW mode merged nothing) and list the approved task ids in `approved_tasks`, with
`approval_recorded` on each of those steps. A step that enters a decision state again needs a person again. `stored_status` is the unchanged stored value, and the read-only API's `objective` and
`objectives` routes carry the same result as `effective_status` (their `status` stays the stored value).

Use `forgecommand attention` to see approval and publication items interactively. To inspect them by direct command:

```bash
TASK_ID='CHANGE_ME'
INTENT_ID='CHANGE_ME'
forgecommand task show "$TASK_ID"
forgecommand task approve "$TASK_ID" --reason "why you approved it"
forgecommand task reject "$TASK_ID" --reason "why you rejected it"
forgecommand task retry "$TASK_ID" --reason "why you want to retry it"
forgecommand publication status "$INTENT_ID"
forgecommand publication commands "$INTENT_ID"
forgecommand publication publish "$INTENT_ID"
```

The operator must verify the exact base, candidate, target branch, and non-force command before running the git commands shown by `publication commands` or `publication publish`. A recorded receipt is not independently verified publication evidence.

## Repository-specific networking

Network requirements are repository metadata. A failed WireGuard or other private-network requirement blocks only repositories that declare it. It must not block unrelated local or public work.

## Service logs

```bash
journalctl --user -u forgecommand-workstation.service -n 100 --no-pager
journalctl --user -u forgecommand-workstation.service --since today --no-pager
```

Never copy secrets, full environment dumps, or unbounded worker output into an issue or chat. Use event identifiers, digests, bounded previews, and artifact paths.

## Directories agents may read (`directory_grant_roots`, FC-32.2)

By default agents read only their own working copy. A work project's owner can allow a step's agent to read one or more other directories on this machine, **read-only**, but only inside folders an administrator lists. An administrator lists them with `forgecommand setup setting`:

```bash
forgecommand setup setting directory_grant_roots --add /srv/example/shared --plan
forgecommand setup setting directory_grant_roots --add /srv/example/shared --confirm DIGEST
forgecommand setup setting directory_grant_roots --remove /srv/example/shared --plan
```

The same change can be made on the Admin page's Settings card. Each command prints the exact change and a digest and writes nothing until you run it again with `--confirm DIGEST`; the change is backed up first and put back if the controller could not load it. `forgecommand setup setting list` shows the current roots.

- **Empty by default.** With no roots nothing can be requested or granted, and the capability read (`GET /api/v1/capabilities/deployment`, section `directory_grants`) says so. A change takes effect for new work at the running controller's next dispatch cycle, with no restart; a running step keeps what it started with. Only an administrator changes them (the command at the workstation, or the Admin page's Settings card); a project's owner can only choose among them.
- **Each root** is an absolute path in plain form (no `~`, no `.` or `..`, no trailing slash) to an existing directory, reached without a symbolic link in any component. The controller refuses to start, naming
  `directory_grant_roots`, for `/`, a system directory or anything inside one (`/usr`, `/etc`, `/proc`, `/sys`, `/dev`, `/boot`, `/run`, `/var`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/opt`), the home folder or a
  parent of it, the controller root or the workspace root (or a folder above or below either), a folder listed twice, or more than 16 roots.
- **A root must not contain other mounts.** A shared directory is mounted with everything below it, so a directory that has another filesystem (a network share, a mounted disk, a bind mount) anywhere inside it is refused
  at dispatch and again when the agent starts, with a message naming the directory and the mount; the step is blocked until the mount is removed or the owner shares a directory without one. Mount points are read from
  the machine's own mount table.
- **Choose roots with care.** A granted directory and everything under it is readable by the agents of that project. Put only files there that every person who can own a project may share; do not name a folder that
  holds credentials, keys or other people's work. A hard link inside a root can expose a file that lives elsewhere on the same filesystem, so keep roots to folders you control. A symbolic link inside a granted
  directory is not followed by the controller's reads, and inside the sandbox it can lead only to what is mounted there.
- **Sandbox program.** A directory is shared by mounting an open descriptor (`--ro-bind-fd`), which needs a bubblewrap release that supports it. If yours does not, steps with a granted directory are refused with a plain
  reason; update bubblewrap or have the owner revoke the directory.
- **Who allows what.** A collaborator can ask; only the project's owner or an administrator allows or revokes. Steps already running keep a revoked directory until they finish. Steps on other machines (SSH, worker service,
  cluster), in the pane-based runtime and in environment previews do not get shared directories and are refused when their project has one.
- **A restart with a root removed** does not delete grants: the grant stays recorded, a step that carries it is blocked with a message naming the folder, and the owner can revoke it.

## Folders where a person may receive work (`writable_folders`, FC-37.13a)

An administrator can set aside a folder on this machine for one person. An administrator sets it with `forgecommand setup setting writable_folders --add FOLDER --account ID` (or `--account none` for the workstation only; `--remove FOLDER` takes one out), planning first and then confirming with the digest, or on the Admin page's Settings card. The stored value looks like this:

```json
{ "writable_folders": [ { "path": "/srv/example/ana", "account": "ac-0123456789abcdef" },
                        { "path": "/srv/example/desk", "account": null } ] }
```

- **Empty by default.** With the key absent or `[]` no folder is allowed. A change takes effect for new work at the running controller's next dispatch cycle, with no restart. It cannot be set by an agent or by a person who is not an administrator; the same checks the controller makes at start are made on the plan, so a value that would stop the start is refused with its reason.
- **One person per entry.** `account` is that person's account id (the Admin page lists them); `null` means the workstation only, which is how a single-person installation with no accounts uses it. Each entry has exactly
  `path` and `account`: any other key, or an account that is not text, stops the start.
- **Each folder** is an absolute path in plain form (no `~`, no `.` or `..`, no trailing slash) to an existing directory, reached without a symbolic link in any component. The controller refuses to start, naming
  `writable_folders` and the entry's position, for `/`, a system directory or anything inside one, the home folder or a parent of it, the controller root or the workspace root (or a folder above or below either), a
  folder with a name that starts with a dot, or more than 64 entries. **Entries may not overlap**: two entries that are equal, or one inside the other, stop the start, so every folder belongs to one person.
- **Who may use a folder.** A path a person types must be an entry or lie below one, and that entry must name that person's account. The workstation may use any entry. **An administrator has no extra right here:** being an
  administrator does not make another person's folder theirs. An administrator and the workstation can still read the copy of a person's work, and cannot write to that person's folder. A name that starts with a dot is refused
  anywhere in the typed path, and so is a `.git` that is a file (a linked working copy or a submodule); a `.git` directory is allowed. A path under another person's entry is refused with the same words as a path on no
  entry, so a refusal never says that someone else has a folder.
- **Shown, read-only.** The capability read (`GET /api/v1/capabilities/deployment`, section `writable_folders`) and the Admin page list the folders: an administrator and the workstation see every entry; anyone else sees
  only their own.
- **No effect yet.** In this release the list is shown and a typed path can be checked against it. Nothing imports from a folder, nothing is written to one, and no request or step changes.

Use dedicated folders (for example `/srv/example/ana`), not a person's home folder or a folder that holds credentials.

## Where projects may be added from (`project_roots`, `project_git_hosts`, `project_size_cap_mib`)

Three settings say where a person may add a project from. All three are empty or at their default until an administrator sets them, so with none set nothing can be added from a folder or a Git host. They are changed from the Admin page (Settings card) or with `forgecommand setup setting` (each change is shown first and made with `--confirm DIGEST`); never by hand-editing the file. The folder settings are read when a person adds a project from the app (below); the Git host settings are read by the same add for a checkout that has a remote.

- **`project_roots`**: the folders a person may add a project from. `forgecommand setup setting project_roots --add /srv/projects --allowed everyone` (or `--allowed ID[,ID]` for chosen accounts; `--remove FOLDER`). The Admin page asks "Who can add projects from here": Everyone, or only the accounts you check. **Everyone means anyone allowed here can add any folder in it as their own project**, so choose accounts when the folder holds more than one person's work. Each folder follows the rules of the folders agents may read (an existing folder reached without a link, not `/`, a system folder, the home folder, the controller or workspace root), must be owned by the account the controller runs as, and may not overlap another entry. An account id that does not exist is refused when you set it; an account removed later simply no longer matches.
- **`project_git_hosts`**: the Git hosts a project may come from. `forgecommand setup setting project_git_hosts --add-host git.example.test --provider gitlab --profile none` (`--profile` is repeated for more credential profile names, `none` meaning no sign-in; `--network 10.1.2.0/24` repeated for networks the host may also be reached on; `--remove-host ADDRESS`). Give `ssh://git.example.test:2222` for SSH; the default is https. The address is stored in one canonical form (lower case, ASCII form of the name, default port 443 for https or 22 for ssh) and refused if it holds a user name, a path, or an address with a zone. With no networks listed the host must resolve to public addresses only; a listed network may not include this machine, link-local addresses (including 169.254.169.254), the unspecified address or multicast. A host is listed once for each scheme and port.
- **`project_size_cap_mib`**: how large an added project may be, a whole number of MiB from 1 to 102400 (2048 unless changed): `forgecommand setup setting project_size_cap_mib --set 4096`.

Guided setup has one optional step for the first folder, "Approved locations for adding projects from the app": it asks for one folder (an empty answer skips it; answers-file key `project_root_path`). With no more than one account it approves the folder for everyone without asking who; with two or more it asks (`project_root_allowed`: `everyone` or account ids separated by commas) and, for everyone, warns that anyone allowed here can add any folder in it as their own project. It shows the plan and applies it only after your yes (`approve_project_root: true` in an answers file). In a Kubernetes install it says to use Admin > Settings. On the Work page a signed-in person sees "Adding a project from the app needs an approved location or Git host" while nothing is approved for them; an administrator gets a link to Admin > Settings.

**Adding a project from the app.** A signed-in operator or administrator whose account an approved location allows sees "Add a project" on the Work page's start view (the button is hidden while nothing is approved for them). Steps: select **Add a project**; type the full path of a folder (a Git checkout, or one with no Git yet) inside an approved location; leave the credential profile empty unless the checkout's Git host needs one an administrator named; select **Show plan** and read it (the project id, the folder, whether it follows a remote or is local only, who can see it); select **Confirm**, then **Add the project** in the confirmation that follows. If the folder has no Git yet, the sheet asks "This project doesn't have a Git repository yet" and shows two options. **Option A** lets ForgeCommand set it up: the sheet says how many files (and how much, in KiB or MiB) the first commit will hold, which files are left out, and lists each secret-looking file with a box, unchecked so it stays out; checking one shows a second box, "I have checked this file holds no secret", and only a file with both boxes checked is included. Select **Confirm option A**, then **Set up Git and add the project**. **Option B** shows the commands to run yourself (leave secret files out of `git add`); run them, then select **Check again**. The project is private to the person who added it. A refusal is shown in the sheet in words and nothing is changed. The command line path stays: `forgecommand repo add PATH` has no approved-location limit and is the way to add from the workstation. If an add stops before it finishes, the next start of the controller settles it and an administrator sees a notice on Status and on the Admin page (Maintenance tab, "Project adds that did not finish"); look at the folder it names, then select **Acknowledge**.

**Adding a folder from the command line.** `forgecommand repo add PATH --plan --visibility private` (then `--confirm DIGEST`) gives the same answers as the page for the folders it cannot register as they are. A folder with no `.git` is refused with "This project doesn't have a Git repository yet" and the two options: ForgeCommand can set it up for you from the Add a project page, or you run the commands it prints (`git init -b main`, `git add` the files you choose, leave secret files out, `git commit`) and run `repo add` again. Nothing is written and no Git runs. A checkout with Git and no remote at all is registered as a local-only project, like one added from the page: the id defaults to `local/FOLDER`, the default branch is the branch the checkout is on (a detached HEAD or a branch with no commit is refused in words), no remote is contacted, and the provider is the `--provider` you name or that of an existing entry. A checkout that has remotes but none named `origin` is refused (rename the main remote to `origin`). A checkout with `origin` is registered exactly as before.

**A location on a network mount.** Reading a folder's Git information for an add runs in a separate short-lived program that is stopped after 5 seconds, so a location that stops answering cannot hold up the controller; at most two such reads run at once. If the file system is so stuck that even the stopped program cannot finish (a hard-mounted network file system waiting for a lost server), that location is marked "not responding": adds from it are refused with "the folder location is not answering; ask an administrator to check it", an Admin notice names it, and ForgeCommand clears both by itself once the program finally ends. Other locations keep working. Mount a network location with options that let blocked reads fail instead of waiting forever (for NFS, `soft,timeo=...` rather than `hard`); with a hard mount, adds from that location wait for the mount to answer again.

A change takes effect for new work without a restart. If one of these settings in the file is invalid the controller does not start and names it; `forgecommand setup setting repair` shows what it would drop.

### When a person's folder with Git is on history the managed copy does not have (`forgecommand folder`, FC-37.13e2)

An import of a folder with Git must build on the managed copy's `main`. If the person rewrote the folder's history (an amend, a reset, a rebase), or started Git in the folder after a first import without it, an import refuses and its words
name this command. Two verbs on the workstation, as `account` is (local command-line access; no page, route or request reaches them):

```
forgecommand folder history /srv/example/ana
forgecommand folder accept-history /srv/example/ana --commit 8f3c2a1d4b5e6f708192a3b4c5d6e7f8091a2b3c --reason "Ana amended her last commit to drop a file"
```

- **`folder history PATH`** reads and changes nothing. It shows the managed copy's `main`, the folder's `HEAD`, whether one builds on the other (`SAME`, `DESCENDS`, `DIVERGED` or `NO_GIT`), the open steps that would refuse a move
  (up to eight, then a count), the hand-overs delivered to the folder and not restored, and any move that was cut short.
- **`folder accept-history PATH --commit ID --reason TEXT`** moves the managed copy's `main` to the folder's `HEAD`, its files and index with it. It shows what moves and what stays and asks y/N (`--yes` in a script, as `account` does).
  `--commit` must be the full id of the folder's `HEAD` as `folder history` showed it; it is read again under the folder's lock and must still be that commit, so the act is bound to what you saw. The person's folder is never changed and no
  Git runs in it. The old `main` is kept in the managed copy as `refs/forgecommand/before-history/<id>`, so every step, review and write recorded against the old history stays reachable. Two audit rows record it:
  `FOLDER_HISTORY_MOVE_STARTED` and `FOLDER_HISTORY_MOVED` (repository, from, to, who, why).
- **Refused, with nothing moved:** a folder without Git; a `HEAD` that already is `main`; a `HEAD` that builds on `main` (a normal request imports it, unless a move was cut short: then this command finishes it); a `--commit` that is not the `HEAD`; a managed copy with edited files; the folder's
  lock held (a write, a restore, an import or another move is running: wait, then try again); and **any open step of the folder**, named: cancel it, or write an approved one to the folder first. A step on the old history that is
  started later is refused when its result is handed over, and says to describe the work again.
- **Cut short:** run the same command again. It finishes the move, and when only the last audit row is missing it writes it once.
- **What stays:** the old commits stay in the managed copy on this machine, including anything the rewrite was meant to remove, and no command here purges them; rotate anything the rewrite removed. Later work on the folder can still read
  them, because agents get linked worktrees of the managed copy. A clean start is the folder under a new listed path, which makes a new managed copy. Merging a hand-over already delivered to the person's repository brings the old
  commits back. Nothing is sent anywhere, no cloud grant changes (a folder holds none), and a later request's check and digest apply to the new `HEAD` as ever.
