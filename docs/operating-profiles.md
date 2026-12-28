# Operating profiles

An operating profile is an optional named overlay, such as "economy" or
"high-assurance", that tightens how ForgeCommand handles work for the
repositories that use it. Profiles live in the controller's policies document under
`operating_profiles` (first set up from `config/policies.json`; see
[where the policies live](#where-the-policies-live-and-how-they-change)) and are
selected by a policy profile's `operating_profile` key. Profile names are data;
ForgeCommand has no built-in meaning for any name.

An operating profile can only make policy **stricter**. It can never relax
the repository's own policy or the built-in safety floor:

- critical-risk work always needs a human;
- changed work always stops for human approval before integration;
- SHADOW mode always blocks pushes and other remote writes.

## What a profile can set

| Section | Fields | How it combines with the repository policy |
|---|---|---|
| `allowlists` | `provider`, `model`, `runtime`, `machine` | Intersection. Omitted means "inherit"; an empty list allows nothing. |
| `limits` | `attempt_limit`, `context_limit`, `runtime_limit_seconds`, `turn_limit` | The lower value wins. |
| `review` | `minimum_mode` | The stricter review mode wins. |
| `verification` | `minimum_depth` | The stricter depth wins. |
| `requirements` | requirement flags | A requirement set by either side applies. |
| `permissions` | permission flags | Granted only if both sides grant it. |
| `retry` | per failure class: action and maximum retries | The lower count and more conservative action win. |
| `capacity_pools` | capacity pools | Added to the capacity policy; a claim must fit both. |

Unknown keys, invalid values, or a reference to a profile that does not
exist stop ForgeCommand from claiming new work under that profile until it is
fixed (on the Admin page, or at the workstation with `forgecommand policy set`
or `forgecommand policy import`). Work already running is not affected.

Without any operating profile, ForgeCommand behaves exactly as before.

## Policy profile flags and what enforces them

The policy profiles (the `profiles` of the policies document) carry boolean
flags. Every flag has an enforcement point in the controller. A flag the
controller cannot enforce is refused when the policy loads rather than ignored,
so a profile can never claim a protection the controller does not provide.

Three flags have earlier spellings, and a file or stored document from an
earlier release may still use them. They are read as these flags
(`assistant_can_push`, `require_model_review`, `model_review_high`), in profiles
and in an operating profile's `requirements` and `permissions`, and the table in
`src/forgecommand/legacy_translation.py` maps each one. A file that sets both
spellings of one flag to different values disagrees with itself and is refused;
both with the same value is accepted. Recorded policies and layer digests are
taken over the earlier spelling, so renaming a key in a file changes no digest
and no recorded policy. A file that uses the new names is refused as unknown by
an older release, which fails closed.

| Flag | What it does |
|---|---|
| `workers_can_push` | Workers never hold remote-write authority unless true. Refused in SHADOW mode regardless. |
| `assistant_can_push` | The same for the assistant push operation (`assistant_push`). Refused in SHADOW mode regardless. |
| `controller_can_push` | Needed for publication approval, and for any merge outside SHADOW mode. |
| `direct_main_push` | Any write to the default branch needs it. |
| `self_merge` | Outside SHADOW mode the controller may merge on its own only when true; otherwise approving and integrating are refused. |
| `automatic_self_deployment` | An automatic `upgrade apply` is refused unless every profile sets it. |
| `allow_public_sync` | Mirror synchronization of a public repository needs it. |
| `allow_no_model_review` | Permits the no-model review modes (see [review policy](review-policy.md)). |
| `require_secret_scan` | Verification and publication approval run a deterministic, pattern-based secret scan of the candidate diff's added lines and fail closed on any finding (see [policies](policies/README.md) for what it recognizes; it is best effort). |
| `require_sensitive_content_scan` | Verification, integration, and publication approval scan the diff and the full text of every changed file, and fail closed on any finding. |
| `require_full_verification` | Verification uses FULL depth (below). |
| `require_model_review` | A model review is forced instead of a no-model mode. |
| `model_review_high` | Retired. It does nothing, and a profile that still sets it keeps loading. `forgecommand doctor` names such a profile so the setting can be removed. HIGH and CRITICAL work always goes to a human. |
| `require_publication_review` | Publication review is required for public repositories (the human publication approval). |
| `human_approval_high` | HIGH-risk work stops for a human before integration, including HIGH work that changed nothing. |
| `human_approval` | Every changed result stops for a human. A result that changed nothing is accepted, and the evidence says so explicitly. |
| `require_qualified_dispatch` | Dispatch to a capability without a valid qualification is refused fail-closed before anything is created or claimed; the task stays READY; operator state shows it as NEEDS_OPERATOR_ACTION with a reason and requalification steps. An unqualified capability is excluded from task planning. Default on in shipped profiles. See [platform benchmark and qualification](platform-benchmark-qualification.md). |
| `restricted_parallelism` | At most one active claim per repository (see [capacity](capacity.md)). |
| `simulation_required` | Dispatch is refused unless the rollout mode is SHADOW or the repository's integration strategy is `simulation`. |

Scans report only rule names, paths, and line numbers, never the matched text.

**FULL verification.** The default depth, STANDARD, runs exactly the task's
required checks. FULL runs those plus every check in the policy's check catalog
whose id is `<repository id>/<check>` (the full id, such as
`org-a/service/unit`; the check is the last segment), all in the same sandbox,
and all must pass. The short form `<repository name>/<check>` (the last segment
of the repository id) is accepted only while no other registered repository
shares that name and the name is not another repository's exact id. When the
short form is ambiguous, FULL verification is blocked, naming the check and the
repositories that share the name, and asks you to rename the catalog check to
`<full repository id>/<check>`; the check is never skipped silently. The combined set must not be
empty: if the task declares no checks and the catalog binds none to the
repository, the work is blocked with a message saying so rather than passing
unverified. An operating profile's `verification.minimum_depth` can also raise
the depth.

**`simulation_required`.** In SHADOW mode every integration is already a
simulation, so the requirement is met. Outside SHADOW mode, work is dispatched
only for a repository whose integration strategy is `simulation`; otherwise the
dispatch is refused before anything is claimed or started, and the message says
whether to change the rollout mode or the strategy. Work already running is
unaffected.

**Forced review mode.** `require_model_review` replaces a
no-model review mode with a model review. The model mode is the strongest one the
review policy itself uses (cross-model if any rule requires it), otherwise a
fresh independent session of the same model. A forced model review does not
remove the final human approval.

**`human_approval_high`.** HIGH-risk work stops at a human before integration
under this flag, including HIGH-risk work that changed nothing. CRITICAL work
and every changed result always stop at a human regardless of any flag.

**`require_qualified_dispatch` and `min_qualification_kind`.** A profile sets
`require_qualified_dispatch` to require a valid qualification for every
dispatched capability; the flag defaults to true in shipped profiles. When the
flag is on, dispatch that cannot produce a valid qualification is refused
before anything is created or claimed, and the task stays READY until the
capability is requalified. The flag applies to both plain and environment
dispatch. `min_qualification_kind` selects the minimum qualification kind
acceptable (`QUICK`, `STANDARD`, `EXTENDED`; default `QUICK`). Qualification
kinds are compared at the composition layer with strictest-wins semantics
(the highest level specified wins). An unqualified capability is also excluded
from task planning, even if `require_qualified_dispatch` is false; unqualified
output is never trusted. See [platform benchmark and
qualification](platform-benchmark-qualification.md#qualified-dispatch-deployment-impact).

Integer limits (`attempt_limit`, `context_limit`, `runtime_limit_seconds`,
`turn_limit`, and retry `max_retries`) must be whole numbers written without a
decimal point (`3`, not `3.0`), so recorded policies stay readable.

Allowlists in an operating profile apply to workers, reviewers, and planners
alike: the provider, model, runtime, and machine are checked before the worker,
reviewer, or planner is called, and an unknown value is refused when the profile
restricts that dimension.

## The check catalog

The check catalog is the list of commands the controller may run as checks. Each entry has an id of the form `<repository id>/<name>` (for example `org-a/service/lint`; the name is the last segment) and binds to that one repository: an entry for `example/repo` is never run for another repository, so one program used for several repositories needs one entry for each. The repository must be registered. FULL verification and environment checks (see the [environment preview guide](environment-preview-guide.md)) read the catalog; nothing else runs from it.

**What is protected.** An approved catalog check names a program file. That file, and the interpreter its first line names (`#!`), are protected: each must be root-owned with root-owned, non-writable parents, checked when the check is approved and again immediately before every run, so no account other than root can change them. What the check reads and runs from the candidate's workspace (scripts, makefiles, configuration, test files) is the candidate's own code; running it is what a check is for, and it is not covered. Root on the controller host or in the approved check image, including package updates, can change the program; that is the residual risk.

**Where the program lives.** Check programs must be installed under /usr (for example /usr/local/bin); the check sandbox shows only /usr, so a program elsewhere could not find its own files. Give the full path of the program (the controller does not search for it).

**Links.** A program path may pass through at most 8 symbolic links. Every link and its target must be under /usr and owned by root. A link that leads outside /usr is refused, for example /usr/bin/awk, which points to /etc/alternatives/awk: name the real program instead (for example /usr/bin/mawk).

**First line of a script.** A program may be a compiled program or a script whose first line is one of two forms. `#!/usr/bin/env NAME` (no options and no `NAME=VALUE`) means the interpreter `/usr/bin/NAME` (only /usr/bin is used; `NAME` must be a plain name), and the controller runs exactly that file, found and checked again before every run, without a search of `PATH`. `#!/ABSOLUTE/PATH` with at most one argument names the interpreter directly; it must be under /usr and not `env`. The interpreter must be a compiled program, not itself a script. A refused Python script says what to do: name the interpreter as the program and the module as an argument, `/usr/bin/<interpreter> -m <module>`.

**Change the catalog.** On the Admin page, open Policies, then the Checks card. Add a check names the repository and the check, then asks for the program and its arguments; Change retypes them (the stored program is never shown); Remove deletes the entry. Each is a preview, then a fresh password or authenticator confirmation (a step-up that works once, for that check and that program, for 2 minutes), then the change. A card row marked "will not run" has a program that fails the rules above. From the command line at the workstation:

- `forgecommand policy set check example/repo/lint -- /usr/bin/example-tool --strict` adds or replaces a check; the program and its arguments come after `--`;
- `forgecommand policy set check example/repo/lint --remove` removes it.

Both show the change first and ask you to confirm it (options such as `--yes` go before the id). The history and audit record a digest of the program, never the program itself.

## Recorded effective policy

When ForgeCommand prepares an attempt, it records the complete effective
policy (the repository profile, operating profile, review, retry, and
capacity components, and the digest of the review policy it names) under a
digest. The same digest is stored on the
attempt and on its later retry, review, integration, and publication
records, so you can always see which rules governed a decision, even after
the configuration changes. Recorded policies are never modified.

## Where the policies live and how they change

The controller holds three documents as its own versioned records: the
**policies** (policy profiles, the operating-profile catalog, the check catalog
and the review policies), the **retry rules** and the **capacity pools**
([capacity](capacity.md)). The first start after an upgrade imports
`config/policies.json`, `config/retry-policy.json` and
`config/capacity-policy.json` exactly as they are, as version 1; nothing widens.
From then on the controller's newest version is the source of truth, and the
files are used only to set a controller up and for `forgecommand policy import`
and `policy export`. A change is a new version that applies to **new work** with
no restart. A decision already made keeps the digest of the policy it was made
under.

Administrators change them on the Admin page, one field or one profile at a
time (a flag, an allowlist, a limit, a retry rule, a pool, a profile, or the
profile a repository or a [group's](guides/admin-page.md#repository-groups)
current members use). Every change is previewed with **every rule it
weakens**, confirmed, and recorded with who, when and why. A change based on an
out-of-date version is refused, and a document that would not be valid is never
stored.

An administrator may tighten anything and may loosen limits, allowlists and
review settings. **Only the workstation** can grant push, merge,
self-deployment or public sync (`workers_can_push`, `assistant_can_push`,
`controller_can_push`, `direct_main_push`, `self_merge`,
`automatic_self_deployment`, `allow_public_sync`), change the commands the
controller runs as checks, turn off `human_approval_high`, or create or assign
a profile that does any of those. The Admin page refuses them for every kind of
sign-in, including the emergency administrator, and prints the command to run at
the workstation. The security floor cannot be turned off from anywhere.

## Commands

```bash
forgecommand policy show [--profile PROFILE]
forgecommand policy explain --repository REPOSITORY
forgecommand policy history [--document policies|retry|capacity] [--limit N]
forgecommand policy export [--document policies|retry|capacity] [FILE]
forgecommand policy import FILE
forgecommand policy set flag|allowlist|limit|retry|create-profile|delete-profile|repo-profile ...
```

`show`, `explain`, `history` and `export` are read-only. `show` lists the policy
profiles, the operating profiles and the retry rules of the controller's
current versions; `explain` shows the effective policy for a repository and, for
each rule, which layer it came from. `set` and `import` are workstation
commands: each shows what will change and every rule it weakens, and asks y/N
(`--yes` in a script). `import` reads a policies, retry or capacity file,
shows the differences first, and refuses a file that is not valid. Examples:

```bash
forgecommand policy set flag example-profile human_approval true
forgecommand policy set allowlist example-limits-v1 machine --add example-machine
forgecommand policy set limit example-limits-v1 attempt_limit 2
forgecommand policy set retry TIMEOUT --max-retries 1 --delays 30
forgecommand policy set create-profile --empty example-limits-v1 --layer operating
forgecommand policy set repo-profile example/repo example-profile
```
