# Capacity policy

ForgeCommand reserves capacity before any work starts. Each reservation (a
*claim*) belongs to one capability on one machine and is released when the
work completes, fails, is canceled, times out, or is recovered after a
restart. A capacity policy lets you add further limits on top of the
built-in ones, without changing code.

## Where the pools live

The controller holds the capacity pools as its own versioned document. The
first start after an upgrade imports `config/capacity-policy.json` as it is, as
version 1 (a missing file means the built-in default, no pools). From then on
the controller's newest version decides every claim, and a change applies to the
next claim with no restart. Administrators change pools on the Admin page
(**Capacity limits**) or at the workstation (`forgecommand limits set-pool` and
`remove-pool`); `forgecommand policy import` and `policy export` read and write
the file format. Each change is previewed, audited, and recorded in the
activation ledger. Raising or removing a pool is listed as a weaker rule.

## Default behavior

The default policy has no pools:

```json
{"kind": "CapacityPolicy", "policy_id": "default", "pools": [], "schema_version": "1.0"}
```

With no pools, only the built-in limits apply: each capability's slot count
and each machine's configured concurrency.

## Pools

A pool limits how many claims (or how much CPU, memory, or GPU) can be in use
at once among the claims it selects. Each pool has:

- `pool_id`: a name used in messages;
- `selector`: which claims it applies to, by dimension values, for example
  `{"machine": ["builder-1"]}`; an empty selector applies to all claims;
- `group_by`: dimensions that split the pool into separate groups, for
  example `["machine"]` for one limit per machine;
- `limit`: the maximum in use per group;
- `unit`: `slots` (default), `cpu`, `memory`, or `gpu`;
- `on_unknown`: `refuse` (a claim with an unknown value for a selected or
  grouped dimension is refused) or `match` (treat it as matching).

Dimensions: `global`, `machine`, `runtime`, `provider`, `model`, `repository`,
`project` (currently the repository), `task_class`, `trust_zone`,
`network_zone`, `cost_class`, `cpu`, `memory`, and `gpu`. Values are plain data
taken from controller records; ForgeCommand does not hard-code any provider or
model.

**A pool on a group.** A selector can also name a repository group:
`{"group": ["example-group"]}`. The pool then limits the running work of the
group's *current members* together, for example three slots across all the
repositories of `example-group`. Membership is read fresh at every claim, so
adding or removing a member changes what the next claim is judged against; a
claim that is already running keeps running. `group` is a selector only (it is
never stored on a claim, and a pool cannot be grouped by it). A group grants
nobody anything; it only names repositories for the pool. A group that a pool
names cannot be deleted until the pool is removed.

A new claim must fit in every pool that selects it.

**Unknown demand.** A task's CPU, memory, and GPU demand comes from its
capability requirement. If that requirement is missing or damaged, the demand is
*unknown*, never zero. A pool that limits `cpu`, `memory`, or `gpu` then follows
its own `on_unknown` rule: with `refuse` the claim is refused with
`capacity_pool_unknown:<pool>` and a message to repair the plan; with `match` it
counts as using none of that unit. Pools that limit `slots` are not affected,
because a slot is always known. An existing claim whose demand was unknown counts
as zero, since it was admitted under that rule.

**Restricted parallelism.** A policy profile that sets `restricted_parallelism`
adds one more pool, `restricted-parallelism`: one slot across every active claim
of the repository, so only one task per repository holds capacity at a time. A
second dispatch for that repository stays ready and is refused with
`capacity_pool_exhausted:restricted-parallelism` until the first finishes. The
pool id is reserved; a capacity policy that already uses it blocks new claims
until the pool is renamed.

Usage is always computed from the claims currently held, so every way a claim
is released also frees pool capacity.

## Safety rules

- An invalid capacity document is never stored, so it can never be applied: a
  corrected file is imported with `forgecommand policy import`. The one way new
  claims are refused is a capacity file that could not be used when the
  controller first started and has not been replaced yet; that blocks all new
  claims until a corrected file is imported. It never means "unlimited".
- Changing the policy never cancels work that already holds capacity; it
  only affects new claims.
- Each policy that takes effect is recorded by digest.
- When a pool is full, the task stays ready and the reason names the pool,
  for example `capacity_pool_exhausted:gpu-per-machine`.

## Commands

```bash
forgecommand capacity show
forgecommand limits show
forgecommand limits set-pool example-pool 3 --group example-group
forgecommand limits set-pool example-repository-pool 1 --repository example/repo
forgecommand limits set-pool example-everything 8 --all
forgecommand limits remove-pool example-pool
forgecommand machine abandon --machine-id ID --actor NAME --reason TEXT
```

`capacity show` is read-only and lists each pool's used, limit, and available
values per group. `limits show` lists the pools with their use and the limits
that are changed elsewhere: the worker limit (`worker_limit` in
`config/controller.json`; the running controller reads the new value before it
starts the next work, once no worker is running, so no restart is needed) and
each machine's concurrency (its manifest, imported again with
`forgecommand machine import --manifest machine.json --actor operator --reason "new concurrency"`).
`limits set-pool` creates a pool, or changes the limit of an existing one; the
scope of a new pool is `--all`, `--repository` or `--group`. Each change is
shown, with every rule it weakens, and asked y/N (`--yes` in a script).

`machine abandon` is for a machine that is permanently gone. It releases
the capacity that machine's work was holding and moves that work to human
approval, with an audit record. It never contacts the machine and never
accepts the abandoned work. It cannot be used on the `local` machine.

## Disk used by project copies on worker machines

A worker keeps a copy of each project it has worked on, and the controller sends only the changes after the first job. One Admin setting bounds this, one value for all machines: `workers.project_cache_cap_bytes` (default 10 GiB per machine, `0` = off, at most 1 TiB; a machine also keeps a free-space floor of the larger of 2 GiB and 10 %). The largest whole project sent in one piece is fixed at 512 MiB. Set the cache cap with `forgecommand settings set workers.project_cache_cap_bytes 20GiB` or on the Admin page. A job that exceeds its disk estimate can fill the worker disk: the setting bounds the copies, not what an agent writes. Even the copies can pass the cap by at most one copy that is being stored at that moment: a machine is never over the cap by more than that one store in progress.

Storage-efficient job folders need a worker root on a filesystem that supports copy-on-write copies (XFS with reflink enabled, or btrfs). On any other filesystem, such as ext4, the worker checks the project out in full for each job, which works and uses more disk. The workstation's own folder is ext4, so this applies to worker machines whose root you place on XFS or btrfs.
