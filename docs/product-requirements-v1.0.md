# ForgeCommand product requirements v1.0

**Status:** proposed v1.0 product contract.  This defines target behavior and
does not claim that every item is already implemented.

## Product, distributions, and boundaries

ForgeCommand is the user-facing product; its controller is the internal,
authoritative component.  ForgeCommand Workstation and ForgeCommand Platform use one shared
core.  Linux/systemd is the first Workstation target, but Platform is portable
and adaptable: it may be single-user/local, or use an optional trusted-network
or team profile.

| Capability | Workstation | Platform |
| --- | --- | --- |
| Deployment | One local operator | Same core, local/single-user or optional team profile |
| Configuration | Explicit `forgecommand-workstation` profile | `$XDG_CONFIG_HOME/herdr`, falling back to `~/.config/herdr`, is the default, not an invariant; explicit profiles may override it |
| Network | Controller loopback only | Loopback core; optional selected private/WireGuard Virtual Private Network (VPN) profile |
| Dashboard | v1 read-only | Read-only baseline; mutating intents are an optional profile |
| Publication | Manual local publication only | Same ledger; provider adapters are deferred |

`https://controller.example.test` is a configurable example, not a fixed
product URL. The controller binds only to loopback. Private/VPN access, if enabled,
uses a separate authenticated Transport Layer Security (TLS) reverse proxy bound to a selected WireGuard or
private interface; it forwards to loopback and never grants database access.

## Invariants and authority

- SHADOW is default.  A changed result never silently accepts, publishes,
  pushes, merges, or alters a default branch.
- The controller owns repository/base/candidate/integration identities, scope,
  finalization, integration, deterministic checks, and durable evidence.
  Planner, worker, reviewer, Open Multi-Agent Platform (OMP), and endpoint output is untrusted input.
- Result-first recovery, authenticated-stop proof, capacity/lease ownership,
  bounded/redacted evidence, retry/cancel determinism, and protected handling
  of unknown shutdown remain mandatory.
- v1.0 has no controller GitHub credentials, remote writes, force publication,
  automatic production activation, or fabricated atomic multi-repository Git.

| Term | Normative meaning |
| --- | --- |
| Friendly label | Profile-defined presentation text (for example Fast Agent, Coding Agent, Deep Advisor, Independent Reviewer).  It grants no authority. |
| Model role | A qualified capability: routine execution, complex implementation, planning/advice, or independent review. |
| Tier | Ordered minimum capability: `basic < standard < advanced`; routing may promote, never lower required tier. |
| Exact identity | Provider-qualified provider/model/version, endpoint/profile/capability ID, catalog/config digest, context, slots, and compatibility flags. |
| Independent reviewer | A distinct exact identity and invocation from the executor. |

Labels cannot select a model, change a role, lower tier, or make an endpoint
available.  Exact identity and role/tier rules are controller inputs.

## Versioned contracts and qualification

Every v1 object uses the normative envelope
`{schema_version, object_id, payload, payload_sha256}`. JavaScript Object Notation (JSON) is the contract data format. `payload_sha256` is
the Secure Hash Algorithm 256-bit (SHA-256) digest of canonical JSON for `payload` only; it does not hash envelope
metadata, host bindings, or derived controller evidence.  The following
separate canonical objects have independent versions/digests.  Benchmark state
is not a FleetManifest field.

For v1, canonical payload bytes are exactly JSON-native finite values only;
object keys are lexicographically sorted by Unicode code point using Python's
stable sort; insignificant whitespace is omitted with comma/colon separators;
the result is UTF-8 with `ensure_ascii=False`, no Unicode normalization, and
lowercase JSON literals. Arrays preserve order. `payload_sha256` is SHA-256 of
those payload bytes only.

| Contract | Required identity, evidence, and state fields |
| --- | --- |
| `EnvironmentSpec` 1.0 | Payload holds desired inputs only: environment/policy identity, repository members with repository ID, exact base commit and ref policy, requested scopes/checks, service/resource nodes, directed acyclic graph (DAG), acceptance criteria, risk, and qualification requirements. Candidate/integration commit identifiers are derived controller-run evidence; host checkout paths are bindings outside payload/digest. |
| `FleetManifest` 1.0 | Immutable payload holds fleet/deployment/profile IDs, endpoint/capability IDs, URL/network/TLS/auth posture, exact provider/model/build identity, role/tier/context/slot/compatibility metadata, catalog/config/harness digests, and activation policy. |
| `QualificationRecord` 1.0 | Immutable payload holds manifest digest, endpoint/capability/profile IDs, exact provider/model/build identity and catalog/config/harness digests, benchmark/health kind/result, bounded evidence digest/location, observed time, expiry, telemetry summary, and actor. |
| `ManualPublicationRecord` 1.0 | One immutable observation: environment/repository IDs, derived base/candidate/integration commit identifiers, expected/observed remote/ref, command/checklist/change/evidence digests, expiry, actor, receipt observation, attestation, independent verification evidence, divergence reason, and optional `supersedes_record_id`. |

Revocation and supersession are append-only events referencing a record ID and
payload digest; they never mutate FleetManifest or QualificationRecord.
Availability is derived from the manifest, record, and applicable event chain.
Likewise, the current publication receipt is derived from the immutable
ManualPublicationRecord chain; attestation is a new observation and never
mutates a prior record.

Only a fresh, non-revoked QualificationRecord exactly bound to the active
FleetManifest, endpoint, identity, catalog/config/harness, role, and tier can
yield capability AVAILABLE.  It expires when recorded and is invalidated by
endpoint/identity/catalog/harness/config/profile/resource-policy/compatibility
change, unhealthy telemetry policy, or explicit revocation.

Syntactically valid imported endpoints without qualification are
`UNQUALIFIED`/`UNAVAILABLE`, never guessed available. Private Local Area Network (LAN) Hypertext Transfer Protocol (HTTP) needs a
recorded data-boundary acknowledgment. Public access requires TLS. Secrets
and raw endpoint responses are not stored.

## Strict `inspect -> plan -> apply`

After profile generation, `forgecommand setup` is a strict three-stage workflow.

1. **Inspect** reads filesystem/configuration/Git metadata only from
   user-selected roots and declared paths. It cannot use network, endpoint,
   health, service-manager, model, Controller, or database calls; create/open a database or
   write-ahead log (WAL); migrate; synchronize; cache; write; or start/stop services.
2. **Plan** creates a deterministic canonical change set and digest listing all
   mutations, backups, confirmations, and preconditions.  It has no side
   effects.
3. **Apply** requires confirmation of that digest, rechecks preconditions and
   refs, creates declared backups, and performs only listed mutations.  Changed
   facts invalidate the plan.  `sudo`/system-service work needs separate
   approval.

Acceptance includes a read-only-fixture test that inspect cannot create
database/WAL/cache/state or invoke migration, networking, service, model, or writes.

The contracts initially read/write major 1 only; there is no v0.
Named legacy repository/config input is accepted only through an adapter and is
not called `EnvironmentSpec` 0. This v1 contract was originally written against
controller database schema 24, controller configuration schema 1.0, and
`inference_endpoints` schema 1.2. The installed Workstation and later Platform
source checkpoints have moved beyond that original schema baseline; see
[current validation](validation.md) for release-truth versions. Persistence for the v1 objects is implemented. Future
major input is rejected purely before side effects and downgrade never writes.
N/N-1 policy begins only once a prior published major exists.  A legacy
repository ID maps to an implicit one-member environment without rewriting
historical rows or digests.

## Functional requirements

- Setup discovers/imports existing local model servers (such as llama.cpp), OMP, Herdr,
  repositories, and units only from explicit roots/paths.  It never LAN-scans.
- Setup inspection/plan/apply has its own measured walkthrough target, to be
  set by packaging qualification; it is not the quick-qualification target.
  Model/config activation requires confirmation.  Quick qualification on a
  prepared machine targets 15 minutes or less and excludes downloads/builds;
  standard/extended profiles remain optional.
- Override accepts only stable qualified capability/profile ID; it persists
  actor, reason, requested ID, selected ID, then fully revalidates identity,
  qualification, load, risk, and tier at dispatch.  It cannot lower tier.
- `forgecommand run "PROMPT"` derives only unambiguous registered repository scope and
  bounded checks.  Real ambiguity asks questions.  First-release multi-repo
  plans are previewed/editable and require confirmation.
- EnvironmentSpec carries desired cross-repository DAG, service/resource nodes,
  exact base SHA/ref policy, and requested scope/checks.  Candidate/integration
  SHAs are controller-derived evidence after execution.  Multi-repo operation
  is a durable saga, never fake atomic Git.
- A verified changed result becomes `HUMAN_APPROVAL_REQUIRED`.  Explicit local
  approval plus verified integration yields `READY_FOR_MANUAL_PUBLICATION`,
  meaning complete locally/not published; that path never yields `ACCEPTED` or
  `PUBLISHED`. Verified `NO_CHANGE` may become `ACCEPTED` after controller verification.
- One bounded repair is allowed where policy permits; further repair, ambiguity,
  review failure, or changed publication requires human action.  Reviewer
  identity/invocation remains distinct.
- Publication commands are shell-safe and preflighted, bind exact refs/SHAs,
  never force/default-branch-write, and expire on ref change.  Receipts are
  `PENDING`, `RECORDED`, `VERIFIED`, `DIVERGED`, or `UNKNOWN`.  Attestation is
  only RECORDED; VERIFIED requires independent read-only verification.
- Workstation v1 dashboard is read-only.  Dashboard approval/cancel is optional
  Platform functionality with extra confirmation for restart/profile activation.

## Security, acceptance, and release

Prompts, evidence, and telemetry remain local and bounded/redacted unless an
operator exports a bundle.  Endpoint credentials are never logged or handed to
workers.  User units are default; setup asks before system units/privilege.

v1.0 acceptance requires invariant, read-only-inspection, N/N-1,
qualification expiry/revocation, no-tier-lowering, EnvironmentSpec/saga,
publication-state/receipt, and Workstation walkthrough tests. The recorded
Workstation evidence proves the bounded local release, not every deferred
Platform requirement; see [validation](validation.md) for dated results.

Workstation 1.0 is the shared core plus constrained local distribution, manual
publication ledger, and read-only dashboard.  Platform adds portable/adaptable
profiles without weakening the core.  Provider generalization, remote
publication adapters, forge credentials, remote/default-branch writes,
automatic publication, LAN discovery, and a desktop-native GUI are non-goals.

## Related material

- [Install guide](guides/install.md)
- [Workstation setup reference](workstation-setup.md)
- [Operations guide](operations/README.md)
- [Current validation](validation.md)
