# Testing

The normal automated suite is deterministic and does not require a live local model server, llama.cpp, Herdr, OMP, Codex, network providers, or active user services.

## CLI output mode in tests

Commands print plain English by default (D-017). Tests that parse CLI stdout run in JSON mode: `tests/__init__.py` and
`scripts/run_tests_parallel.py` default `FORGECOMMAND_OUTPUT=json`, and a module that does not otherwise import `tests` adds
`import tests`. `tests/test_plain_output.py` covers the renderers, mode selection, the private CLI log, and plain error output;
a test of plain output clears or overrides the variable with `patch.dict(os.environ, ...)`.

## The real agent supervisor process

`tests/test_acp_supervisor_process.py` starts the real supervisor (`python -m forgecommand.runtime.acp_supervisor`, launched as the controller launches it)
against a small fake agent program (`tests/fake_acp_agent.py`) through the production bubblewrap argument list. It checks the start, one mediated write, the
published result packet, an authenticated stop and the cleanup (no agent process, socket or terminal left, the attempt lock released). Where bubblewrap cannot
create a sandbox for an unprivileged user the module is skipped with a plain message; nothing is faked in its place.

## Opt-in container and cluster tests

`FORGECOMMAND_DOCKER_TESTS=1` runs the Docker smoke tests and `FORGECOMMAND_KIND_TESTS=1` the throwaway Kubernetes cluster tests (both need their tools and are skipped otherwise).
On a host where `docker build` cannot reach the network through its default bridge, set `FORGECOMMAND_DOCKER_BUILD_NETWORK=host` to build the test image on the host network.

`FORGECOMMAND_AUTHENTIK_TESTS=1` runs the sign-in proof against a real identity provider (FC-42): a throwaway Authentik and its PostgreSQL in Docker (images pinned by digest in `tests/fixtures/authentik/compose.yaml`; the first run needs network to pull them), a scratch controller, and the provider sign-in as a person does it (the steps it follows: `docs/guides/identity-provider.md`; its limits are in the module's docstring). Without the variable, or without a working Docker, every test in the module is skipped with one plain reason; `tests/test_authentik_skip_logic.py` proves that in the default suite.

```bash
cd /path/to/development-checkout
FORGECOMMAND_AUTHENTIK_TESTS=1 FORGECOMMAND_AUTHENTIK_CONTROLLER_PORT=8794 \
  PYTHONPATH=src systemd-run --user --scope --quiet -p MemoryMax=4G -p MemorySwapMax=0 timeout 900 \
  python3 -m unittest tests.test_authentik_sign_in
```

The memory cap is a cgroup limit (`systemd-run --user --scope`), not `prlimit --as`: an address-space cap starves a real agent tool's runtime of thread address space and fails tests falsely. Where there is no systemd user manager, use `prlimit --as=4294967296` in its place and expect that risk.

The scratch controller's port is a free one unless `FORGECOMMAND_AUTHENTIK_CONTROLLER_PORT` names another (never 8765 or 8000, which the test refuses). Authentik is published on a free port of `127.0.0.1` only, under the Compose project `forgecommand-fc42-<random>`, and `docker compose -p <project> down -v` removes exactly that project's containers, network and volumes when the run ends, also after a failure. A run that was killed leaves its project behind: list it with `docker compose ls`, then remove it by hand with the same `down -v` command (the test never removes any other project). The two recorded runs took 93 and 261 seconds, most of it Authentik's start and the wait for it to load its certificate (it does so at start and then about every three minutes); the 900-second timeout covers it.

## Full deterministic suite

```bash
cd /path/to/development-checkout
env PYTHONPATH=src \
  PYTHONPYCACHEPREFIX=/tmp/forgecommand-pycache \
  python3 -m unittest discover -s tests -q
PYTHONPYCACHEPREFIX=/tmp/forgecommand-pycache \
  python3 -m compileall -q src tests
git diff --check
```

Two worker test modules (`tests/test_px11_worker_reflink.py` and `tests/test_px11_worker_reflink_evidence.py`) need a directory on a filesystem that supports
reflinks (XFS with `reflink=1`, or Btrfs), named by `FC_TEST_REFLINK_DIR`. Without it they skip and say so, and `scripts/gate_tools.py` lists it among the optional
skips. To run them, make a small reflink filesystem and point the variable at a directory on it, for example (as root; about 4 GiB is enough):

```bash
truncate -s 4G /var/tmp/reflink.img && mkfs.xfs -m reflink=1 /var/tmp/reflink.img
mkdir -p /mnt/reflink && mount -o loop /var/tmp/reflink.img /mnt/reflink && chown "$USER" /mnt/reflink
FC_TEST_REFLINK_DIR=/mnt/reflink python3 -m unittest tests.test_px11_worker_reflink tests.test_px11_worker_reflink_evidence
```

The latest recorded Platform source-suite evidence is 992 passing tests on
2026-10-03 (535.408 seconds, unsandboxed), after the Step 6 standby preflight
correction. Authenticated local socket/process-isolation checks require that
execution environment. Treat counts as dated
evidence rather than permanent assertions: adding valid tests changes them.
Workstation-release and Platform-source evidence are kept separate in
[validation](../validation.md).

The suite removes git's repository-locating variables (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_CONFIG*` and the like) from its environment at import, so
inherited hook variables cannot point a test's git commands at a real repository; `scripts/run_tests_parallel.py` does the same for its children and
fails the run if the checkout's own git config changed.

## What the suite covers

- SQLite migrations, integrity, backup, transactions, and restart recovery;
- immutable briefs, plans, packets, identities, digests, and schema validation;
- capability discovery, stale data, role/risk/tool checks, fallback, capacity, and Fleet activation;
- Atomic objective creation, dependency gates, write-scope conflicts, and repository context caching;
- Agent Client Protocol (ACP) initialization, callbacks, permission decisions, terminal mediation, cancellation, timeouts, output bounds, and process identity;
- path traversal, symbolic links, `.git` denial, environment filtering, network denial, and request replay handling;
- result binding, missing/malformed results, deterministic verification, Git lineage, documentation gates, and integration isolation;
- canonical failure classification, deterministic retry and deferral, rework limits, and result-first recovery;
- read-only Application Programming Interface (API) pagination, cursors, redaction, bounded evidence, dashboard truthfulness, readiness diagnostics, and desktop notification behavior;
- SHADOW-mode remote denial, real default-branch immutability, manual-publication receipts, and environment preview controls; and
- Workstation setup inspection, plan determinism, apply, rollback, import, release qualification, and service artifacts.

## Focused tests

Run the smallest relevant module while developing, then run the complete suite before release. Examples:

```bash
PYTHONPATH=src python3 -m unittest tests.test_acp_runtime -q
PYTHONPATH=src python3 -m unittest tests.test_workstation_setup -q
PYTHONPATH=src python3 -m unittest tests.test_slice9_release_execution -q
PYTHONPATH=src python3 -m unittest tests.test_run -q
PYTHONPATH=src python3 -m unittest tests.test_slice6_environment_advance -q
PYTHONPATH=src python3 -m unittest tests.test_assistant_lifecycle_contract tests.test_assistant_lifecycle_restart_matrix -q
```

For fast feedback, `scripts/run_tests_parallel.py` runs each test module in its
own process (about 2.5 minutes for the whole suite, against about 11.5 minutes
sequentially). `--only-slow` and `--skip-slow` select the end-to-end modules that
set `SLOW_END_TO_END = True`, and module names can be listed to run only those.
Each module runs under a cgroup memory cap (`--memory-max SIZE`, default `4G`; `0` or `none` turns it off), made with
`systemd-run --user --scope -p MemoryMax=SIZE -p MemorySwapMax=0`, so a runaway module is killed alone; without a systemd
user manager the runner says so and falls back to `prlimit --as`.
For a gate run, add `--require-tools`: it first runs `scripts/gate_tools.py`, which fails the run (exit 2) and names
each missing tool the suite would otherwise skip on (ruff at the pinned version, helm, PyYAML, node, git, OpenSSL,
bubblewrap, prlimit, OpenSSH, socat, `ss`, qrencode, pdftotext), and at the end it lists the optional environment skips
that did not run (kind, Authentik, Docker, sandbox-net, setuptools/wheel, OMP). Run `python3 scripts/gate_tools.py`
alone to check a host before a long gate. The runner also puts `tests/` on `PYTHONPATH`, for modules that import a
sibling helper module by name.
The sequential `unittest discover` run above remains the release gate.

## Local pre-push check

`scripts/hooks/pre-push` is a quick local check that runs when you `git push`. It catches the slips that waste a review round
(a file that does not compile, whitespace errors, a retired product name, a provider or model name in product code) in about
fifteen seconds, before the commits leave your machine. It is **not** the full gate: it does not replace the full deterministic
suite below, which stays required for every package.

Turn it on once in each checkout (it is opt-in and per checkout; a linked worktree of that checkout shares the setting):

```bash
git config core.hooksPath scripts/hooks
```

It runs these checks, in this order, and reports every one that fails:

| Check | What it runs | Why it matters |
| --- | --- | --- |
| compile | `python3 -m compileall -q src scripts` | A file that does not compile cannot be imported. |
| whitespace | `git diff --check` over the commits being pushed | Whitespace errors hide real changes in later diffs. |
| brand | `python3 scripts/legacy_brand_scan.py` | Keeps the rename complete. |
| neutrality | `tests.test_neutrality_scan` and `tests.test_legacy_brand_scan` | Keeps product code free of provider and model names. |
| ruff | `ruff check --no-cache src tests scripts` | Finds undefined names, syntax errors and the other rules in `pyproject.toml` before a run does. |
| state_docs | `python3 scripts/check_state_docs.py --tree . --tip <commit>` | Keeps `docs/state/CURRENT.md` and `docs/validation.md` equal to Git and the code (see below). |

The ruff check needs ruff **0.17.3** (the version `pyproject.toml` and the hook both name; install it with `pip install ruff==0.17.3`, into any environment you like). With
no ruff installed the hook prints `SKIPPED ruff` and the push goes ahead, so a fresh checkout can still push. With a different ruff version it refuses, because another
version could judge differently, and tells you which one to install. This is a local check, not a gate: making it mandatory belongs to the public CI job (FC-38). Which
rules are enforced, which are not and how many findings each has are recorded in `pyproject.toml` (`[tool.ruff.lint]` and `[tool.forgecommand.lint-baseline]`), and a test
pins them. A type check (`mypy`, version and count recorded in `pyproject.toml`) exists as a baseline only; nothing enforces it yet.

What is checked is what you push, not what is checked out. For every ref being pushed the hook exports that commit with
`git archive` into a private scratch directory and runs compile, brand, neutrality, ruff and state_docs there, so another checked-out branch or
uncommitted edits neither fail nor pass a push (several refs are each checked). The whitespace check reads the commits being
pushed: for a branch that already exists on the remote, the commits it adds; for a new branch, the commits since its merge base
with the remote's main branch, or the whole branch when that main branch is not known locally (for example on a first push,
or when pushing to a URL instead of a named remote). Deleting a branch runs no content check at all.

The hook only reads. It writes nothing into your tree (the scratch directory, which also holds any bytecode, is removed on exit
and on an interrupt), uses no network, starts no server and does not need the controller, so it does not use the shared
full-gate slot. When a check fails it prints which ref and which check, why it matters, the command to see it again, and the
first lines of its output, then refuses the push. A normal push takes about fifteen seconds for each ref.

The `state_docs` check reads the state block in the "## Now" section of `docs/state/CURRENT.md` (a fenced block whose info string is `state`, with
`version`, `schema`, `main` and `main_schema`). It refuses the push when `version` or `schema` differ from the code, when `main` is not a commit the pushed
history contains or `main_schema` is not the schema at that commit, when the pushed commit contains a newer `main` than the block names, or when a section of
`docs/validation.md` (or the "Now" section) says "Not on `main`" about a commit that is on `main` and has no line starting `**Now on `main`:**`. It only
reads Git and works offline; when no `main` branch is known it skips the `main` rules and says so. **When you merge a package into `main`, update `main` and
`main_schema` in the block (and the "Where the work is" text in the same section) in the merge commit or the next commit**; a file cannot name its own commit, so
`main` names a main commit, not the commit that holds the block. A ref whose tip is the main commit (a release tag on the main tip) passes when `main` is the tip's first parent, the state commit on top; the pre-push check hands tag refs to the same check, so the other rules still run. A tree without `scripts/check_state_docs.py` shows `SKIPPED state_docs`.

To bypass it for one push, use `git push --no-verify`. Do that only when you know why a check cannot pass, and still run the full
gate before the package is accepted. The list of checks is the `CHECKS` line near the top of the script; a new check is one
`check_<name>` function plus its name in that line. `tests/test_pre_push_check.py` exercises the hook with real pushes between
scratch repositories.

Do not import a test class into another test module at module level: the loader
would collect it there too and run every test body twice. Share setup through the
fixtures in `tests/` (for example `tests/environment_advance_fixture.py`), or
import the class inside the function that uses it. `tests/test_cli_surface.py`
also parses every command shown in these documents, so a documented command that
does not match the CLI fails the suite.

The Platform step-5 tests use deterministic fake processes and temporary
databases. They never invoke Codex, contact a provider or network service, or
signal a real process. A passing source gate does not complete the separate
step-6 live qualification.

Do not weaken an existing assertion to make a change pass. If intended behavior changes, explain the invariant and add stronger positive and negative coverage.

## Migration testing

Migration tests must start from a copy of the prior schema, not a newly created current database. Never exercise migration against the live controller database. Verify both schema shape and preserved data, then run `PRAGMA integrity_check` on the temporary result.

## Live qualification

Live qualification is separate from automated tests because it can allocate model memory, start workers, create worktrees, and alter controller runtime state. It requires explicit operator approval.

A model or harness change receives a fresh, time-bounded qualification for its exact endpoint catalog, model identity, configuration digest, hardware profile, role, tools, context, and capacity. After activation, run one controller-routed no-change objective before changed work. Keep SHADOW mode, record real branch and remote identifiers before and after, and finish paused, drained, and at zero active workers.

Never restart or reconfigure live model services from the deterministic suite.

## Continuous integration

CI is secondary evidence: its result never blocks a merge, a push or a release. The full gate run locally stays the release rule.

`.gitlab-ci.yml` defines two jobs. The first, `gate`, runs on a pipeline schedule, by hand (a web pipeline) and by trigger, and never on a push (the second, `scan`, is described below). A person creates the daily schedule in GitLab, under CI/CD, Schedules; nothing in the repository creates it. `gate` runs `scripts/ci/gate.sh` in a Python 3.12 container: the script installs the tools the suite needs (git, openssl, node, socat, bubblewrap, OpenSSH, iproute2, qrencode, poppler, the ACL tools, `jsonschema`, `cryptography`, `PyYAML`, `setuptools` for the wheel-build tests, and ruff at the version pinned in `pyproject.toml`). When the job runs as root, as in the Python image, the script installs as root and then runs the suite as an unprivileged account that owns the checkout (`forgecommand-ci`, created if missing), because the installer and worker setup refuse root and root ignores file modes; as any other user it runs the suite as is. It runs `python3 scripts/run_tests_parallel.py` with the outbound proxy removed and `scripts/ci/test-guard` on `PYTHONPATH`, which refuses any connection to a non-loopback address. The log is kept as the `gate.log` artifact for 14 days. `CI_GATE_ARGS` passes extra arguments (for example a few module names) to the test runner, for a quick check of the pipeline itself. The runner prints a failed module's detail as soon as that module finishes, so the log of a job stopped at its time limit shows the failures up to then.

**Where test state goes.** The tests create controller state in temporary folders, and ForgeCommand accepts controller state only on ext4, XFS or Btrfs. A job container's `/tmp` is usually overlayfs. `gate.sh` therefore makes `TMPDIR` on the job's build volume, under `CI_BUILDS_DIR`, when the runner sets it. A runner without `CI_BUILDS_DIR`, such as the one in the GitHub workflow, gets `TMPDIR` as a new folder inside the system temporary folder (the job's own `TMPDIR`, or `/tmp`). If `CI_BUILDS_DIR` is set but is not a writable folder, the script uses `.pytest_cache` in the checkout. Before it installs anything, it prints the filesystem type of that folder (`stat` prints `ext2/ext3` for ext4). On any other type it stops with one line that names the filesystem, and the runner then needs a build volume on ext4, XFS or Btrfs. When the folder made under `CI_BUILDS_DIR` has a path longer than 25 characters (a `CI_BUILDS_DIR` longer than 15), the script warns that socket tests may fail, because socket paths must fit in 107 bytes, and carries on. The account that runs the suite owns the folder. Each test module gets its own empty home folder under it (the runner's `--module-home`), and the script removes the folder when it ends.

A site overrides the top-level `variables:` in `.gitlab-ci.yml` (or sets them as project CI/CD variables): the image (`CI_PYTHON_IMAGE`) and the proxy settings (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`). The job timeout comes from `timeout:` in the job (120 minutes for `gate`) and the project settings; a runner's own maximum can be lower.

A second job, `.github/workflows/ci.yml`, runs on pull requests (and by hand) on a GitHub-hosted Ubuntu 24.04 runner. It installs the package from source into a clean Python 3.12, then runs the same `scripts/ci/gate.sh` under a 4 GiB per-process memory cap and a 55-minute limit, and keeps `gate.log` for 14 days. It has a read-only token (`contents: read`), uses no secrets, and pins every action to a commit.

**The scan job.** `scan` is the second job in `.gitlab-ci.yml` (its own stage, after `gate`, and independent of it). It runs on a pipeline schedule (create a daily one in the project's CI/CD schedules), by hand (a web pipeline) and by trigger, and never on a push; `.github/workflows/ci.yml` has the same job on a daily schedule and by hand. It runs `python3 scripts/ci/scan.py`, which downloads the pinned scanner (Grype), checks its SHA-256 against the pin and against the release's published checksums before it opens the file, refuses on any mismatch, updates the scanner's vulnerability database, and scans the three locked package sets (`deploy/wheelhouse/runtime.lock`, `build.lock`, `sdist.lock`). When the site variable `SCAN_IMAGE` names an image reference the scanner can read (for example `registry:host/name:tag`), it scans that image too. The job has no image builder (it runs in the plain Python image, with no Docker), so it reads a published image instead of building one; with `SCAN_IMAGE` empty the report says "image: not scanned". The job keeps `scan-report.md` (one page: the scanner and its pin age, the database age, findings by severity, failures, warnings, accepted risks) and `scan-report.json` (every finding) for 30 days. The proxy and any mirrored-database address are the job's environment variables from the site settings at the top of the CI file; the script holds none.

The response targets are: a fixable finding fails the job when it has been fixable for longer than **3 days (Critical), 14 days (High) or 45 days (Medium)**, counted from the date the fix was published, and only warns before that. A finding with no fix yet only warns, and Low findings are counted. Exit code 0 is clean or warnings only; 1 is a fixable finding past its target, or an expired accepted risk; 2 is a scanner or database that cannot be trusted: it could not be fetched, a hash did not match, the vulnerability database is older than 3 days (or has no date), the pinned scanner is older than its limit, or the scanner's own advisory feed names the pinned version. The job never passes silently on a stale database or scanner.

To accept a risk, add an entry to `scripts/ci/accepted-risks.json` with the finding's `id`, the `package`, the `reason`, who accepted it (`accepted_by`) and an `expires` date (`YYYY-MM-DD`). The finding is then reported as accepted and does not fail the job; on the day after `expires` the job fails until the finding is fixed or the entry is renewed with a new reason. An entry for a finding the scanner no longer reports warns "remove it".

**Pinned tools.** `scripts/ci/tool-pins.json` is the one file that pins the tools the CI downloads (Helm for the gate and the scanner for the scan job): each entry has the version, the exact download URL, its SHA-256, the URL of the release's published checksums, the release date and `max_age_days`. The scanner is itself tracked: the report shows its pin age, warns when the pin has used 80% of its `max_age_days` (60 days for the scanner), and fails with exit 2 when it is older, so a stale scanner cannot pass for a clean scan. The pin is renewed by the refresh script, which moves the version, URL, hash and release date together; renewing it is a reviewed commit that goes through the gate like any other dependency change.

The sandbox tests need a runner that lets bubblewrap create user namespaces (for example a privileged pod); without it they fail with a plain message.
