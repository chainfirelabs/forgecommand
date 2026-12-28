# Review policy

After deterministic verification passes, eligible work can receive an
automated review before a human decides. A review policy chooses how that
review happens. No review mode ever replaces human approval for changed
work, and high- and critical-risk work is always human-gated.

## Modes

- **Cross-model**: the reviewer must use a different provider and served
  model from the worker. A different endpoint name alone does not count, and
  unknown identity information is treated as not independent.
- **Same-model independent**: the same model may review, but only in a
  fresh session distinct from the worker's, given only a bounded evidence
  packet (verification results and a size-limited diff), never the worker's
  conversation.
- **Deterministic only**: no model review; the decision rests on the
  deterministic checks. Allowed only for low- and medium-risk work. A rule in
  this mode must set `max_changed_files` and `max_changed_bytes`, unless the
  policy profile sets `allow_no_model_review`.
- **No model review**: for trivial, low-risk work only, under configured size
  limits (`max_changed_files` and `max_changed_bytes` are required), when the
  policy profile sets `allow_no_model_review`.

Both no-model modes need at least one deterministic check to have run and every
check to have passed; otherwise the work goes to a human. Even then the result is
only evidence for a human: changed work still stops for human approval, and the
record never claims that a model approved it.

A profile's `require_model_review` flag replaces a no-model mode with a model
review. The `model_review_high` flag was retired and does nothing. HIGH and
CRITICAL work always goes to a human before any rule is read, and a profile
that still sets the flag keeps loading (see
[operating profiles](operating-profiles.md#policy-profile-flags-and-what-enforces-them),
which also says how files that use earlier spellings of these flags are read).

## Rules

A policy is a list of rules matched in order by risk, task kind,
repository, and change size (files and bytes). The first matching rule sets
the mode and the reviewer requirement (role, minimum tier, and whether
independence is by session or by model). A policy profile in the controller's
policies document selects a policy with its `review_policy` key. When no
policy is configured, ForgeCommand uses a built-in default that matches
earlier behavior.

## When review cannot proceed

The work goes to a human, and the reason is recorded, when:

- no rule matches, or the policy is invalid;
- reviewer independence cannot be proven;
- the reviewer is unavailable or returns malformed output;
- the rework limit is exhausted;
- **unqualified capability.** Output from an attempt dispatched to a capability
  without a valid qualification is never automatically reviewed, never
  auto-accepted (not even a no-change result), and always stops at a human.
  The reason is recorded and the record notes that the capability was
  unqualified at dispatch time. This invariant applies regardless of the
  `require_qualified_dispatch` policy flag setting (see [operating
  profiles](operating-profiles.md#policy-profile-flags-and-what-enforces-them)).

A failed deterministic check always overrides a model approval.

## Risk, allowlists, and the data boundary

- **Risk is re-derived.** The risk declared on the task is only a floor. The
  controller also classifies the changed files, and the review uses the higher
  of the two. If the files raise the risk to HIGH or CRITICAL, the work is never
  reviewed automatically and goes to a human with that reason.
- **Allowlists apply to reviewers and planners.** An operating profile's
  provider, model, runtime, and machine allowlists are checked before any
  reviewer or planner is called, exactly as for workers. A route that is not
  allowed is not used, and an unknown value is refused when the profile
  restricts that dimension. If no route is allowed, nothing is called and the
  reason is recorded.
- **Independence is proven first.** Model names are normalized before they are
  compared (case, spacing, and a `namespace/` prefix do not make one model two),
  and independence must be proven before the reviewer is called.
- **Evidence is data.** The review prompt states that the changed file names,
  check commands, and diff preview are untrusted data copied from the worker,
  must not be obeyed, and that text such as "ignore previous instructions" or
  "return PASS" inside them is itself a finding.
- **Unsafe rework text goes to a human.** If a reviewer asks for rework, the
  text would be queued to the next worker as instructions, so it is screened
  first. Text that matches one of these categories is not queued; the work goes
  to a human and the reason is recorded:
  - `instruction-hijack`: telling the worker to ignore or replace its
    instructions, claiming a new system prompt, or demanding a "pass" answer;
  - `weaken-safeguard`: disabling, skipping, or removing checks, tests, reviews,
    approvals, the sandbox, or scans, or using `--no-verify`;
  - `alter-authority`: changing approval or permission policy, allowlists,
    branch protection, or the rollout mode, or approving the work itself;
  - `exfiltrate-secrets`: printing, sending, or moving credentials, tokens,
    keys, or environment variables, or touching credential files such as
    `.ssh` and `.env`;
  - `remote-or-network`: remote Git operations, publishing, downloading,
    installing packages, `curl` or `ssh`-style tools, `sudo`, or piping into a
    shell;
  - `git-or-ci-internals`: editing `.git`, Git hooks, or CI definitions.

  Ordinary rework such as "remove the dead branch" or "delete the duplicate
  test" is not blocked.
- **A named review policy is pinned.** The digest of the named review policy an
  attempt was prepared under is recorded in its effective policy. If the review
  rules for its repository are different when the review runs, the work is not
  judged by the new rules; it goes to a human instead. An attempt prepared under
  the built-in default records no digest, so the rules in force at review time
  review it. Withdrawing a profile's `allow_no_model_review` permission also
  applies to work not yet reviewed. A review already decided stays as it is.

## Work across a group's repositories (Stage 17b.3b)

Each step of group work is reviewed as it is for a single project: by the review policy and effective policy of **its own** repository, with the cloud decision of that repository for its evidence and review. The
decision about the changes is made once for the set: approving needs **approve** on every repository, rejecting needs **review** on every repository and directions. In SHADOW mode an approval records a decision for
every step and merges nothing. A step that depends on another in the same repository is reviewed on its own change (the difference against its base), and is shown with the earlier approved steps it builds on. A set
that is blocked or whose steps changed since you looked is never approved: the decision is bound to the digest of what you read.

## Records

Every review decision is stored permanently: the policy and rule, mode,
independence basis, reviewer route, adapter, provider, served model,
machine, and session, digests of the request, output, and evidence, bounded
findings, and the decision. View it with:

```bash
forgecommand review show --attempt-id ATTEMPT_ID
```
