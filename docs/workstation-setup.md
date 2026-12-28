# Workstation setup reference

This document explains the exact setup boundary. For a beginner-friendly installation walkthrough, use the [install guide](guides/install.md#install-with-one-command).

`forgecommand setup` follows four deliberate steps:

1. `profile` creates a versioned setup profile.
2. `inspect` reads only the paths you explicitly provide.
3. `plan` shows every proposed file change.
4. `apply` writes only the approved plan after all required confirmations.

Setup does not download models, contact model endpoints, invoke an agent, open the controller database, start a service, or run `systemctl`. On the currently prepared workstation, the service was installed and enabled as a separate approved operation after setup.

Default locations (no flag needed): the controller configuration is `~/.local/state/forgecommand/config` (`$FORGECOMMAND_ROOT/config` when that variable is set; `$XDG_STATE_HOME` replaces `~/.local/state` when it holds an absolute path), setup evidence and the desktop-notification cursor are in `~/.local/state/forgecommand-setup`, the command is `~/.local/bin/forgecommand`, and the unit is `~/.config/systemd/user/forgecommand-workstation.service`. The unit starts the same command with `--root ~/.local/state/forgecommand`, which is where `forgecommand` looks on its own, so no `--root` is needed afterward. Setup recognizes only these names. A host that still holds a launcher or unit under an older name is migrated by the maintenance runbook, not by setup.

The profile is `forgecommand-workstation`. It pins the launcher and unit resources `forgecommand-user-launcher-v1` and `forgecommand-user-unit-v1` by SHA-256, and setup refuses a profile whose pinned bytes differ from the packaged templates.

## Output you redirect

`setup profile`, `setup inspect` and `setup plan` write the JSON that the next step reads with `--profile`, `--inspection` and `--plan`. `setup inspect` and `setup plan` print JSON when their output is redirected to a file or pipe and describe the result in words on a terminal; `setup profile` prints words unless you ask for JSON. Pass `--json` (or set `FORGECOMMAND_OUTPUT=json`) in scripts so the choice never depends on where the output goes.

## Create and inspect a plan

Only the OMP paths are required. Set every value containing `CHANGE_ME` before running this block:

```bash
INSTALL_ROOT="$HOME/.local/share/forgecommand/CHANGE_ME"   # the release name
WORK_DIRECTORY='/absolute/path/CHANGE_ME/setup-work'
OMP_EXECUTABLE='/absolute/path/CHANGE_ME/omp'
OMP_CONFIGURATION_ROOT='/absolute/path/CHANGE_ME/omp-config'

HC="$INSTALL_ROOT/venv/bin/forgecommand"
PROFILE="$WORK_DIRECTORY/workstation-profile.json"
INSPECTION="$WORK_DIRECTORY/inspection.json"
PLAN="$WORK_DIRECTORY/plan.json"
APPLY_RECORD="$WORK_DIRECTORY/apply-record.json"

"$HC" setup profile --json > "$PROFILE"
"$HC" setup inspect \
  --profile "$PROFILE" \
  --omp-executable "$OMP_EXECUTABLE" \
  --omp-configuration-root "$OMP_CONFIGURATION_ROOT" --json > "$INSPECTION"
"$HC" setup plan --inspection "$INSPECTION" --mode CLEAN --json > "$PLAN"
```

Add `--repository-root` (repeatable), `--endpoint-file`, `--config-root`, `--state-root`, `--launcher-path`, or `--unit-path` only to override a default. The launcher records the Python interpreter that ran setup, so run setup with the release you want the service to use.

When the service unit on disk is the one the last applied setup wrote, `inspect` also keeps the listener settings you leave out: `--api-listen`, `--api-allow-origin`, `--dashboard-port` and the worker listener. `--no-api-listen` and `--no-worker-listen` turn a listener off. [Turn it on by hand](guides/setup-wizard.md#turn-the-listener-on-without-the-wizard) has the details. The setup wizard's service repair follows the same rule. If the unit is missing, or was changed outside setup, the wizard names the listener settings the repair drops, with the commands that put them back, before it asks for your yes. For a missing unit it first asks whether to carry over the listeners from setup's last record of that unit; the default is no. `setup inspect --carry-recorded-listeners` does the same from the command line. It reads the record only when the unit is missing, and never uses a record that was rolled back. When it cannot tell what the unit listened on, it says that.

`--omp-executable` (the absolute path of the OMP program workers launch) and `--omp-configuration-root` (the absolute path of the directory holding the worker's OMP configuration) are required before `plan`: the generated `controller.json` must set `omp_executable` and `omp_configuration_root`, and the controller refuses to load a configuration without them. A plan made from an inspection that lacks them is refused with a message naming both flags. The generated `omp_execution` block selects the sandboxed `acp` transport and does not set `network`, so the safe default `isolated` applies.

`--git-executable` (optional) is the absolute path of the git program the service uses; without it, `inspect` takes the `git` found on your PATH and refuses if there is none. The service unit sets its own `PATH` from the directories of git, the agent tool and the Python that runs ForgeCommand, then `/usr/bin:/bin`, so the service never depends on the PATH it would inherit. A unit written before this line existed still imports.

Use `--mode CLEAN` for a first install (every managed target must be absent) and `--mode REPAIR` to rewrite artifacts that already exist; REPAIR regenerates the managed files, including the minimal registry and policy files, from the profile, keeping a backup of each. A full REPAIR refuses, and writes nothing, when the existing `controller.json` declares any endpoints or the existing `repositories.json` holds any repositories (or either file cannot be read), because it would replace them with an empty skeleton; the message names how many would be lost. To change a configured install use `forgecommand setup setting ...` for controller settings and `forgecommand setup endpoint ...` for model servers, or `--only service` to rewrite just the launcher and unit. Use `--mode IMPORT` only when all managed files already exist and you want the controller to preserve their exact bytes while recording setup evidence. A missing, partial, malformed, or changed target makes import fail closed.

REPAIR is re-runnable. A target whose bytes already equal the planned bytes is not touched and gets no backup; the plan lists these under `unchanged`. A changed target is backed up to `setup/backups/<path digest>-<before-image digest>`, so each backup is bound to the exact bytes it preserves, earlier backups are never overwritten, and a second REPAIR after the target changed again succeeds. A backup that already exists under the same name with different bytes still stops the apply and rolls it back. Rolling back an apply restores exactly the before-image of that apply. Plans, records, and journals written before this change (one backup name per path, no `scope` or `unchanged`) still validate, apply, and roll back.

### Service-only setup

To write a missing launcher or unit while leaving every configuration file untouched (the installer's case), plan with `--only service`:

```bash
"$HC" setup plan --inspection "$INSPECTION" --mode REPAIR --only service --json > "$PLAN"
```

`--only service` is valid only with `--mode REPAIR`. The plan records `"scope": "SERVICE"` and lists only the launcher and unit: it neither renders nor writes `controller.json` or any other configuration file, and apply verifies the recorded scope by re-deriving the mutations. A missing launcher or unit is created; one with different content is backed up and replaced as in REPAIR; one that already matches is skipped. Any other scope value is refused.

### Setup traps

- `environment_review_adapter` in `controller.json`: the disabled form is exactly `{"schema_version": "1.0", "enabled": false}` (or omit the key). Writing `false`, `null`, `{"enabled": false}`, or a disabled object that still carries reviewer settings is refused with a message that names this form.
- A registered checkout needs a local default branch. A clone that only has `origin/main` is refused at `forgecommand repo add` (and reported as BLOCKED by `forgecommand doctor`) with the fix: `git -C <checkout> branch main origin/main`.

## Apply an exact plan

Display the plan digest:

```bash
PLAN_DIGEST=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["payload_sha256"])' "$PLAN")
printf 'Review this plan digest: %s\n' "$PLAN_DIGEST"
```

After reviewing the plan, run:

```bash
"$HC" setup apply \
  --plan "$PLAN" \
  --confirm "$PLAN_DIGEST" \
  --confirm-id PLAN_DIGEST \
  --confirm-id CONFIGURATION_WRITE \
  --confirm-id USER_LAUNCHER \
  --confirm-id USER_SYSTEMD_UNIT \
  --actor workstation-operator > "$APPLY_RECORD"
```

`apply` rereads every planned fact before writing. It uses atomic file replacement, records backups and a reverse journal, and refuses a stale plan. Repeating an already completed plan reports `ALREADY_APPLIED`.

Setup may write only the declared configuration files, deployment profile, launcher, user unit, and setup evidence. It never changes a repository checkout, `.git`, controller database, endpoint file, credentials, model files, system-wide unit, or running service.

## Declare a model server

`setup apply` does not write any model server. To declare one without editing `controller.json` by hand, use `setup endpoint`. It is a separate step with its own plan and confirmation, and it changes only `config/controller.json` (a backup and a short record are kept under the runtime directory, in `endpoint-add/`).

```bash
# a model server on this machine
"$HC" setup endpoint add model-server-1 --url http://127.0.0.1:8000/v1 --plan
"$HC" setup endpoint add model-server-1 --url http://127.0.0.1:8000/v1 --confirm DIGEST

# a model server on another machine on your private network
"$HC" setup endpoint add lan-model-1 --url http://192.168.1.20:8000/v1 \
  --private-target 192.168.1.20 \
  --plain-http-statement "I accept unencrypted traffic to this server on my own network" --plan
# then the same command with --confirm DIGEST instead of --plan

# a model server that also does the jobs (planner, reviewer, approval advice, answering)
"$HC" setup endpoint add local-model-2 --url http://127.0.0.1:8000/v1 --role planner --role reviewer --plan

"$HC" setup endpoint list
```

- `--plan` prints the exact keys that would change (before and after) and a digest, and changes nothing. `--confirm DIGEST` makes the change only if the file, every input and the server's model list are exactly what the plan described; otherwise it refuses and changes nothing. `--json` gives the same result as JSON.
- The address in `--url` must be a literal IP address. A host name is refused, because the controller checks the exact address it connects to; look the name up yourself and use the address. `https://` is refused: this release carries model traffic over plain `http://` only.
- Off this machine, `--private-target` must be exactly the server's address (not a range, not a name) and must be a private address. Public, multicast, unspecified and link-local addresses are refused. `--plain-http-statement` is a sentence in your own words saying you accept that prompts and code cross the network unencrypted; only its sha256 is stored. An acknowledgment already in the file is never replaced, and an address the policy already covers is not added again.
- The server is asked for its model list (read-only), which gives the model it serves and the digest of its catalog. If it lists more than one model, say which with `--served-model-id`. Nothing else is invented: the provider, build, harness, configuration and resource profile are recorded as `unspecified`, and the capacity and risk settings are the most cautious ones (one implementation slot, a 4096-token context, basic tier, low risk, optional). Raise them in `controller.json`, and record the real identity before you rely on the endpoint: `forgecommand model observe --endpoint ID` shows it (read-only), and `forgecommand model change --endpoint ID --actor NAME --reason TEXT` records it.
- `--role ROLE` (repeatable) declares more than implementation for the server: `test`, `documentation`, `refactor`, `verification`, `planner`, `reviewer`, `approval_recommender` or `answer`. The stored roles are `implementation` plus the ones given, once each, in that order; they are part of the plan and its digest, and an unknown role is refused. Without it the server declares only `implementation`. Every declared role is qualified with the server, which takes longer, and setup is not complete until each one passes. A local model takes a job only when its server declares that job's role and holds a current qualification in the active Fleet. To change the roles of an existing endpoint, use `setup endpoint roles`, described next. `setup endpoint list` shows each endpoint's roles.
- `setup endpoint roles ENDPOINT_ID --role ROLE [--role ROLE ...] [--reason TEXT] (--plan | --confirm DIGEST)` replaces the roles of a server that is already configured, so `controller.json` is not edited by hand. The `--role` values are the complete new set, each one a role the qualification suite can test (`implementation`, `test`, `documentation`, `refactor`, `bounded_repair`, `verification`, `planner`, `reviewer`, `approval_recommender`, `answer`, `vision`), stored once each in that order. It uses the same plan and confirm steps (backup and record in `endpoint-roles/`) and changes only that entry's `model_roles`. It is refused for a retired or unknown server, an unchanged set, a role that no other server holds (unless the entry is `optional`), picture input (`accepts_images`) without `vision`, or an unfinished Fleet requalification that names the server. The active Fleet is not changed: work keeps using the active Fleet's roles, and an added role is not used until it is qualified. If a role in the new set, added or already there, needs a higher capability tier than the server has, the plan and the result warn about it, and one of the next steps ends with the `setup setting capability_tier` command that raises it, with the controller's `--root`. Run that command after the role change: it shows the tier change and prints the command that confirms it. To put added roles to use, run `setup endpoint add-roles` (below); its plan names the next free Fleet id.
- `setup endpoint add-roles ENDPOINT_ID --role ROLE [--role ROLE ...] [--reason TEXT] (--plan | --confirm DIGEST)` adds roles to a server after setup. `--role` names only the roles to add; the server keeps the roles it has. The plan changes nothing. It refuses a role the active Fleet already gives the server, a role whose work needs a higher capability tier than the server has (it prints the `setup setting capability_tier` command), a Fleet server with no recorded telemetry source, and an unfinished Fleet requalification that names the server. It names the next free Fleet id and the deployment profile. `--confirm` adds the roles to `controller.json` if they are not there yet, imports the new Fleet version, and qualifies it with the recorded telemetry source. From a terminal, a Fleet with one server is qualified right away, and you are asked before it is activated; otherwise the exact `qualification run` commands are printed. The whole new version is qualified, not only the new roles, because a qualification belongs to the exact Fleet version it was earned for. The model-server guide walks through it in [Add a role to a model server](guides/model-server-changes.md#add-a-role-to-a-model-server).
- `setup endpoint pictures ENDPOINT_ID (--on | --off) [--max-pictures N] [--reason TEXT] (--plan | --confirm DIGEST)` turns picture input on or off for a model server on this machine. `--on` needs the `vision` role first; `--off` keeps it. The plan is refused when the active Fleet checked the server at another address. The model must really read pictures; ForgeCommand does not check this.
- `setup endpoint network (--show | --remove-target ADDRESS | --statement TEXT | --clear-plain-http) [--reason TEXT] [--plan | --confirm DIGEST]` shows and changes the inference network policy without editing `controller.json`. `--show` is read-only: private targets, TLS pins, whether plain HTTP is allowed and an acknowledgment is held, and which servers use each address. `--remove-target` removes an address and its TLS pins and is refused while a server that is not retired still connects to it (retire it with `setup endpoint remove`); removing the last target removes the whole policy section (loopback only). `--statement` replaces the plain-HTTP acknowledgment with the sha256 of the new statement (neither text is stored). `--clear-plain-http` switches plain HTTP off and drops the acknowledgment, and is refused while a server uses plain http:// off this machine. Plan and confirm as for `roles` (backup and record in `endpoint-network/`). The running controller reads `controller.json` again before it starts new work, once no worker is running; a restart is only needed to be sure it has.
- Adding an endpoint sends nothing to it. Next: `forgecommand models add NAME --kind local-model --endpoint ENDPOINT_ID`, then qualify it and activate a Fleet that includes it (`fleet draft --endpoint ENDPOINT_ID`).
- A running controller reads `controller.json` again before it dispatches new work, but only while no worker holds a lease; a restart is the sure way to have it read.

## Verify and start the generated service

Service activation is separate from setup:

```bash
test -x "$HOME/.local/bin/forgecommand"
systemd-analyze --user verify "$HOME/.config/systemd/user/forgecommand-workstation.service"
systemctl --user daemon-reload
systemctl --user enable --now forgecommand-workstation.service
systemctl --user status forgecommand-workstation.service --no-pager
```

The generated service binds only to loopback and may enable optional desktop notifications. Review the unit before starting it.

## Roll back setup files

Rollback is allowed only with the exact apply record and its digest:

```bash
APPLY_RECORD_DIGEST=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["payload_sha256"])' "$APPLY_RECORD")
printf 'Review this apply-record digest: %s\n' "$APPLY_RECORD_DIGEST"
systemctl --user stop forgecommand-workstation.service
"$HC" setup rollback \
  --plan "$PLAN" \
  --record "$APPLY_RECORD" \
  --confirm "$APPLY_RECORD_DIGEST"
```

Rollback refuses to overwrite an artifact that was edited after setup. It does not roll back model services, controller database state, repository work, or remote actions.
