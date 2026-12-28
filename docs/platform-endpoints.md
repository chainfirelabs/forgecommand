# Platform endpoint import and probing

This guide describes the portable Platform distribution. It is deliberately
independent of any one workstation, reverse proxy, DNS service, model server,
or deployment manager. The private Workstation deployment has its own
machine-specific guide and does not define Platform defaults.

## Import an explicit manifest

An operator supplies a versioned manifest containing the endpoints that Herdr
is allowed to contact. An endpoint may be loopback, on an explicitly approved
private network, or behind a configured WireGuard path. Herdr probes only the
listed addresses; it never scans a Local Area Network (LAN), guesses ports, or
discovers adjacent model servers.

The [EndpointManifest 1.0 schema](../src/forgecommand/schemas/endpoint-manifest-v1.schema.json)
and [mixed optional-endpoint example](../examples/v1/endpoint-manifest-mixed.json)
are the import contract. Keep examples aligned with that schema; do not
substitute a FleetManifest, which describes already-qualified capability
metadata rather than import input.

Endpoint input uses literal IP addresses with explicit ports. Loopback is the
default. Private and WireGuard addresses require an operator-configured CIDR
allowlist. DNS names, public Internet destinations, implicit ports, and
credentials are not valid endpoint-import inputs.

Import is a configuration and evidence step, not activation. A syntactically
valid endpoint is recorded as `UNQUALIFIED`/`UNAVAILABLE` until it passes the
required health and qualification gates. Importing a manifest does not replace
the active Fleet, start a service, download a model, or dispatch work.

Validate the example without opening the database or contacting an endpoint:

```bash
forgecommand endpoint validate \
  --manifest examples/v1/endpoint-manifest-mixed.json \
  --private-cidr 10.33.0.0/24 \
  --private-cidr 10.8.0.0/24
```

Import is explicit and records `UNQUALIFIED` intent only. It performs no
network probe:

```bash
forgecommand --root /path/to/controller-root endpoint import \
  --manifest examples/v1/endpoint-manifest-mixed.json \
  --actor operator \
  --reason "import approved endpoint intent" \
  --private-cidr 10.33.0.0/24 \
  --private-cidr 10.8.0.0/24
```

Slice 10.1 supports unauthenticated endpoint profiles only. Credential
references, native provider login, and authenticated model-server profiles are
not implemented in v1; they are future adapter work. Do not put API keys,
passwords, bearer tokens, certificates, credential references, or raw model
responses in JSON, SQLite, logs, or evidence bundles.

## Probe behavior

For each listed endpoint, the controller performs one bounded `GET` request to
`/v1/models` with redirects and ambient proxy use disabled, then preserves the
exact served model identity when available. Response bodies and model catalogs
are size-bounded and redacted in evidence. Health answers only “can this
endpoint respond now?” It does not establish
that the model can safely perform planning, implementation, testing,
documentation, review, or any other role.

The endpoint remains ineligible when any of these are unknown or fail:

- transport and TLS posture for the explicitly configured unauthenticated endpoint;
- the expected `/v1/models` response and exact model identity;
- configured readiness and restart/Out-Of-Memory (OOM) policy;
- role benchmark and review evidence;
- context, tool, slot, and resource limits; or
- the active Fleet and policy binding.

After import, probe one declared endpoint at a time. This appends a sanitized
catalog observation only; it does not qualify or schedule the endpoint. The
required actor and reason are plain-English audit fields: identify who
requested the observation and why it was run. They are recorded with the
observation and do not grant authorization or change Fleet state:

```bash
forgecommand --root /path/to/controller-root endpoint probe \
  --manifest-id platform-endpoint-set \
  --endpoint-id local-optional \
  --actor operator \
  --reason "observe optional local catalog"
forgecommand --root /path/to/controller-root endpoint show \
  --manifest-id platform-endpoint-set
```

Private or WireGuard endpoints require the same administrator-approved CIDR at
probe time. A probe uses one bounded `GET /v1/models`, does not follow
redirects, does not use ambient proxies, and retains only model identities and
sanitized outcome metadata. It is observed-only evidence, not a qualification
record and never schedulable by itself.

Endpoints are independent. If one optional server is offline, malformed, or
times out, unrelated healthy endpoints may still be imported and probed. The
failed endpoint remains unavailable with bounded failure evidence; the
controller must not silently route work to it or fail the entire fleet merely
because an optional member is down.

## Endpoint identity sources (v1.3)

Each endpoint configuration may declare where its identity comes from. This allows ForgeCommand to observe a model server's actual identity (the model it serves, the container or file that runs it, and the configuration files it reads) without storing or logging any secrets or full file contents. Only digests are recorded.

An endpoint with `identity_sources` declared (endpoint schema 1.3; earlier schema 1.2 entries remain valid without sources):

```json
{
  "endpoint_id": "model-primary",
  "url": "http://127.0.0.1:8000",
  "identity_sources": {
    "harness": {
      "kind": "container-image",
      "engine": "docker",
      "container": "model-server-primary"
    },
    "configuration": {
      "kind": "files",
      "paths": ["/etc/model-server/config.env"]
    }
  }
}
```

When ForgeCommand records the identity (`model change`, or `model change --replace-sources` on an unchanged server), it also writes `config_files` to the entry: the path and sha256 of each configuration file, never what is in it. The `config_digest` is the digest of that list. With it, the restore steps after a failed change can name only the files that changed. You never write `config_files` yourself. An entry without it loads as before. A list in the wrong form stops the configuration from loading, and the error names `config_files`. A list whose digest is not the recorded `config_digest` is ignored, and the next recorded change replaces it.

### Harness identity (the model server program)

**Container image** (a running container identified by engine and name):

```json
"harness": {
  "kind": "container-image",
  "engine": "docker",
  "container": "inference-primary"
}
```

- `engine`: `docker` or `podman`.
- `container`: the container name or ID.
- **digest** (observed): the running container's image ID without the `sha256:` prefix (64 hexadecimal characters).
- **build** (recorded): the container's configured image reference from its metadata, e.g., `registry.example/example-server:0.12.0`.

**File** (a file on disk whose bytes identify the server):

```json
"harness": {
  "kind": "file",
  "path": "/opt/model-server/binary"
}
```

- `path`: absolute path to a regular file.
- **digest** (observed): sha256 hash of the file bytes.
- **build** (supplied): a name you provide with `forgecommand model change --build NAME` to identify the version.

### Configuration identity (files the server reads)

```json
"configuration": {
  "kind": "files",
  "paths": [
    "/etc/model-server/config.env",
    "/etc/model-server/settings.conf"
  ]
}
```

- `paths`: 1 to 16 absolute paths, sorted.
- **digest** (observed): sha256 hash of canonical JSON `[{"path": path, "sha256": sha256(bytes)} ...]` sorted by path. File contents are never stored, logged, or shown; only the digest and path names are recorded.

### Catalog identity (the models the server lists)

The catalog digest is always derived from the endpoint's `/v1/models` response:

```json
{
  "model_ids": ["example-model", "example-small"]
}
```

- **digest** (observed): sha256 hash of canonical JSON `{"model_ids": [...sorted...]}`.
- **served_model_id** (recorded): when the catalog lists one model, it is recorded automatically. When it lists several, use `forgecommand model observe --model ID` or `forgecommand model change --model ID` to specify which one the endpoint serves for dispatch purposes.

### Model identity

The model identity is `PROVIDER/SERVED_MODEL_ID`, recorded in the qualification and Fleet configuration. Example: `example-provider/example-model`.

### Observing identity

Use `forgecommand model observe --endpoint ENDPOINT_ID` to see the recorded identity versus what the running server shows:

```bash
forgecommand model observe --endpoint model-primary
```

Exit 0 when the recorded and observed identities match; exit 1 when they differ. The output names each difference in plain English without revealing file contents or secrets.

For a file-based harness, pass `--build NAME` to see how the current build version compares. For a catalog listing several models, pass `--model ID` to name the served model.

Observe is read-only and records nothing. For parts the endpoint does not declare, pass the source flags (they never override a declared source unless you add `--replace-sources`): `--harness-container NAME --engine docker|podman` or `--harness-file PATH`, and `--config-file PATH` (repeat for multiple files). Only these temporary observations are used; nothing is recorded.

To change a declared source (for example a renamed container `model-server-1` to `model-server-1-new`), add `--replace-sources` to `model observe` (read-only, shows `source: old -> new`) and then to `model change`. When the new source shows exactly the recorded identity, only `identity_sources` and `config_files` of that endpoint are rewritten (backed up first, no Fleet change); otherwise the ordinary change plan lists the source changes.

## Qualification and activation

Qualification binds evidence to the exact provider, model/build, endpoint,
harness/configuration digest, hardware/resource profile, context, role, and
slot count. A healthy endpoint can therefore remain unqualified. Benchmarking
recommends roles, tiers, context, and capacity; it does not grant authority.

Tiers are `basic`, `standard` and `advanced`, in that order, in `capability_tier` (controller configuration), in Fleet
manifests and in qualification records. The schemas also accept the three older words so that records written earlier
still validate; the controller compares a manifest and a qualification record by tier name after reading an old word as
its new name, so an existing Fleet and qualification stay valid next to a configuration that uses either spelling.
Neither record is rewritten (their digests are bound), and new drafts and records are written with the new names.

The safe lifecycle is:

1. Import the explicit manifest.
2. Probe listed endpoints and record bounded health/model evidence.
3. Run the selected quick or extended qualification suites.
4. Review recommendations and resource impact.
5. Confirm a new Fleet activation explicitly.
6. Dispatch only after the active Fleet contains fresh, non-revoked
   qualification records.

Until step 5, the active Fleet is unchanged. Replacing a model, harness,
configuration, relevant hardware, context, role, or slot count invalidates the
affected qualification and requires requalification. Any subset of the
manifest may be offline without changing this fail-closed rule.

## Declared private inference targets (network policy)

By default every inference endpoint in `config/controller.json` must be plain
HTTP on loopback, with no credentials in the URL. A controller that must use a
model server outside its own network namespace (a container reaching a
neighboring host or a cluster Service) declares it under
`inference_network_policy`. You do not write this section by hand: the setup
wizard, or `forgecommand setup endpoint add ... --private-target ADDRESS`
(with `--plain-http-statement TEXT` for plain HTTP), adds a target when it
adds the server, and `forgecommand setup endpoint network` shows and changes
it afterward (see [Show or change the policy](#show-or-change-the-policy)).
What is stored looks like this:

```json
"inference_network_policy": {
  "private_targets": ["10.42.0.0/16", "192.0.2.32", "models.example.svc"],
  "allow_plain_http": true,
  "acknowledgement": "<sha256 of the statement you wrote>"
}
```

- `private_targets` lists exact IPs, CIDRs or DNS names. A CIDR must be
  private (10/8, 172.16/12, 192.168/16), link-local, CGNAT (100.64/10) or IPv6
  unique-local; `0.0.0.0/0`, `::/0` and any public range are refused. Nothing
  outside the list is reachable. This release carries inference traffic over
  plain HTTP only, so `https://` URLs are refused.
- A DNS name is resolved every time a connection is opened. Every address it
  resolves to must fall inside a declared IP or CIDR, otherwise the connection
  is refused; the connection is then made to the checked address, never to the
  name again (so a changed DNS answer cannot redirect it). Declare the
  cluster's Service CIDR together with a Service name.
- Plain HTTP off loopback needs `allow_plain_http: true` and a 64-hex
  `acknowledgement`, the sha256 of a statement you wrote accepting that
  prompts and code cross the network unencrypted. Without both, the
  configuration is refused.
- Isolated workers keep `--unshare-net`: they still reach only a loopback alias
  inside their sandbox, which the controller-owned relay forwards to the
  declared target after re-checking it. The target port must be 1024 or higher.
  `omp_execution.network: "host"` supports loopback endpoints only.
- `forgecommand fleet draft` for such an endpoint produces a `PRIVATE` Fleet
  with `allow_lan_http` and the acknowledgment digest, so activation requires
  the `LAN_HTTP_DATA_BOUNDARY` confirmation in addition to
  `FLEET_ACTIVATION`; `qualification run` refuses a manifest that does not
  carry that posture and records it (network, TLS, acknowledgment, policy in
  words) in the evidence.
- `forgecommand doctor` reports `inference.network_policy` in words and is
  DEGRADED while plain HTTP leaves loopback.

Without `inference_network_policy` behavior is exactly the loopback-only rule.

### Show or change the policy

`forgecommand setup endpoint network --show` prints the policy and changes
nothing: the private targets, the TLS pins, whether plain HTTP is allowed and
an acknowledgment is held, and which servers use each address. Each change
below is planned first (`--plan` shows the exact change and a digest, changes
nothing and exits with status 4) and made only with the same command and
`--confirm DIGEST` in place of `--plan`. The previous `controller.json` is kept
as a backup, and `--reason TEXT` is recorded beside it.

- `--remove-target ADDRESS` removes an address and every TLS pin for it. It is
  refused while a server that is not retired still connects to that address;
  retire the server first with `setup endpoint remove`. Removing the last
  target removes the whole section, which leaves this machine only.
- `--statement TEXT` replaces the plain-HTTP acknowledgment with the sha256 of
  the new statement. Neither the old nor the new text is stored.
- `--clear-plain-http` switches plain HTTP off and drops the acknowledgment.
  It is refused while a server uses plain `http://` off this machine.

A running controller reads `controller.json` again before it starts new work,
once no worker is running; restart it to be sure it has. In a container, run
the command in the running container (`docker compose exec forgecommand
forgecommand-entrypoint setup endpoint network --show`); in Kubernetes, in the
controller pod (`kubectl -n "$NAMESPACE" exec forgecommand-0 --
forgecommand-entrypoint setup endpoint network --show`).
The endpoint catalog above keeps its own `--private-cidr` allow-list and
accepts literal IP targets only.

## Deployment boundary

The Platform core exposes adapter contracts for systemd user services, Docker
Compose, and foreground processes. A deployment adapter may map those
contracts to another service manager or container runtime without changing the
endpoint import rules above. Authenticated endpoint profiles and provider
login are future work. Nginx, Unbound, WireGuard, NetBird, Authentik, and a
particular workstation launcher are optional integration examples, not
Platform prerequisites.
