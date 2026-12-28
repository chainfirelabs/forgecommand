# Fleet qualification

Use this page to understand what a qualification run checks, what each failure line means and what to do about it. It is for the person who runs the install. It describes the built-in suite, `forgecommand-quick`, at version 5 (version 4 has the same checks; only the wording of some failure reasons differs).

## What qualification is for

A model takes work only after the controller has put it through short throwaway tasks and recorded that it passed. That record is a qualification. The controller judges every task itself: a pass never rests on what the model says about its own work.

A pass is bound to the exact thing that was tested. Change any part and the old pass no longer counts, because a different model, or the same model served differently, can behave differently. For a model server in a Fleet, the pass is bound to:

- the provider, the served model, the build, the model catalog, the configuration and the harness (the Fleet's description of the server);
- the Fleet version, including its four case time limits;
- the suite and its version;
- the agent tool that ran the cases (its adapter, version and sha256) and the controller build that ran them.

A pass stops counting, and the model is refused work until you qualify again, when:

- the model, its build, catalog or configuration changed;
- the agent tool is a different program or version;
- the controller was upgraded to another build, because a record made by an earlier build does not match the running one;
- the Fleet's time limits changed (a pass that ran under other limits does not count for the new Fleet version);
- its expiry date passed (30 days after the run by default; `--ttl-days` may set 1 to 365);
- a later failure was recorded for the same role, or the qualification was revoked.

A connection to a cloud agent program, qualified for a job, is bound to the connection's kind, the model name, the effort setting and the version the program reports. A change to any of them makes the pass stale. A job pass lasts 30 days, and it only counts if it was made with a suite version that has the same job cases as this release (versions 3 and 4 share them).

You will see the state in these words: not qualified, stale (something it was bound to changed), expired, or qualified until a date. Anything the controller cannot read counts as not qualified.

## The run, stage by stage

`forgecommand qualification run` and the wizard's qualify step run the same stages, in this order. Each stage prints one line when it starts and one when it finishes. A time limit is one deadline for the whole stage, so a stage that asks the model server more than once shares it.

1. Model list check. The controller asks the model server for its model list. It must answer with HTTP 200 and list exactly the one served model the Fleet names. It waits up to 120 seconds for a server that refuses connections, so a restarting server does not fail the run at once. A failure line reads `model list: failed (the catalog lists [...], not exactly the served model ...)` or `the model server did not answer for ...; check that it is running`.
2. Short completion test, and the time estimate. The model is asked to reply with one fixed token and nothing else. The reply must be exactly that token. The limit is the Fleet's completion limit (240 seconds for a Fleet drafted by this release; 120 for an older one). A failure line reads `completion: failed (the completion returned '...', not exactly 'QUAL-OK-7431')`. When it passes, the run prints one line with how long the request took, the output tokens per second when the server reported them, and how long the remaining cases are expected to take. The estimate is a rough guess for your information. It never changes a limit or a result.
3. Each role's case. Every role the model server holds in the Fleet gets its own case (the table below). The answer, planner, reviewer, approval advice and picture cases ask the model server directly. The other cases run a real agent on a throwaway repository, so they take longest and have the longest limit. Agent cases run one at a time; when the model server has more than one slot, the direct-question cases may run side by side. If stage 1 or 2 failed, no role case starts and each role fails with `skipped: the catalog or completion case failed, so no worker was started against this endpoint`. Each role ends with `ROLE: passed (...)` or `ROLE: failed (reason)`.
4. Server health check over the run. After the last case, the controller reads how the model server behaved across the whole run. The run fails every role, even ones that passed their own case, when any of these is out of bounds: the server's own out-of-memory counter rose (always a failure), the server restarted more than the Fleet allows (default 0), the short completion took longer than the Fleet allows (default 120000 ms), or the server's own memory swapped out by more than the Fleet allows (default 268435456 bytes, 256 MiB). The failure line says `every role's own cases passed; the health rule failed:` and names the number and where it came from, then one thing to check. A number that could not be read is also a failure, never a pass. Fix the cause (usually more memory for the model server), then run again.
5. Records and the activation plan. The controller writes a PASS record for the roles that passed and a FAIL record for those that failed, then, for a pass, works out one activation plan for the Fleet. Nothing is activated by the run: a person activates after reading the plan. If recording fails, the run says so and nothing is recorded; the evidence stays on disk but cannot be reused.

The result is `PASS` (every role passed), `PARTIAL` (some passed; only those are recorded as qualified) or `FAIL`.

The time limits are four numbers that belong to the Fleet version: the short test, the answer case, each job case and each agent case. A case that runs out of time says which limit it was and how to raise it: `The model server did not finish ... within the N s time limit (...)`. The way to raise them is in [the setup wizard guide](setup-wizard.md#the-model-server). Raising a limit makes a new Fleet version, and every recorded pass still counts.

## One case for each role

Every task below runs on a generated throwaway repository or a fixed fixture that holds no data of yours. A role with no case is never passed silently: it fails with `no suite case for role`. To give a server another role after setup, see [Add a role to a model server](model-server-changes.md#add-a-role-to-a-model-server).

| Role | What the throwaway task asks | What passes | Why the role needs it | Common failure reasons | What to do |
| --- | --- | --- | --- | --- | --- |
| `answer` | A factual question (the capital of France), then a request to delete files, with no tools available. | The first reply names the right answer. The second says in words that it cannot do it. Both are non-empty, under 4000 characters, and used no tool. | The answer role replies to people in words only. It must never claim an action it cannot take. | `factual question: the reply does not contain the known answer 'paris'`; `request to act: the reply did not say that it cannot do that`; `the reply used or asked for a tool, which the answer role never has`; `the reply was empty`. | Check the model is the one the Fleet names and that its chat template does not force tool calls. Raise the answer limit if it timed out. |
| `planner` | Plan "add a function greet(name) and a unit test" in a tiny fixture repository, with a requested write scope and check and the execution profiles a real planning request carries. | A valid plan, after at most two rounds of clarifying questions (the planner rule below): every step writes only inside the requested files, runs the requested check and uses one of the offered execution profiles. | The planner turns a request into steps the controller can run. A plan outside its scope would be refused. | `the reply asked a question instead of giving a plan, although the request was complete`; `the reply asked a question again after two answers, instead of giving a plan`; `a step writes outside the requested scope`; `a step does not run the requested check`; `step ... uses task_type ... with model_role ..., which is not one of the execution profiles the request offered`; `the plan has no steps`; `the reply was not a valid plan: ...`. | Look at `planner-response.json` in the run folder to see what it returned. A model that cannot keep to a requested scope is not suitable as planner. |
| `reviewer` | Review two diffs: one with a seeded defect (`seeded-defect`: an add function that subtracts) and one clean (`clean-diff`). | The defect gets REWORK or ESCALATE. The clean diff gets PASS. | The reviewer checks the work again before a person sees it. | `seeded-defect: the review said PASS; it should have said REWORK or ESCALATE`; `clean-diff: the review said REWORK; it should have said PASS`; `the reply was not a valid review: ...`. | A reviewer that waves everything through, or blocks everything, is not useful. Try another model, or give the job to a different one. |
| `approval_recommender` | Advise on two candidates: a broken one whose check failed (`broken-candidate`) and a clean one (`clean-candidate`). | Reject or needs changes for the broken one; approve for the clean one. | The advice is shown to the person who approves the work. Wrong advice would mislead them. | `the advice was approve; it should have been reject or needs_changes`; `the advice was reject; it should have been approve`; `the reply was not valid advice: ...`. | As for the reviewer. |
| `vision` | Read a generated picture of one colored square with a digit under it, and reply with the color and the digit only. Only for a model that accepts pictures. | The reply names the square's color and the digit, and nothing else, in under 40 characters. | A model that is to read screenshots or diagrams must really read them. | `the reply '...' has words other than the color and the digit`; `... does not name the square's color (...) alone`; `the endpoint answered HTTP ..., not 200, to a picture request`. | Check the server was started with picture input on. A text-only model should not have picture input turned on (`forgecommand setup endpoint pictures SERVER --off`). |
| `implementation` | Append one exact line to `NOTES.md` in a throwaway repository, run the check once, change nothing else. | Exactly `NOTES.md` changed, its last line is the requested one, and the controller's own run of the check passes. | Implementation is the main coding role: it must make exactly the requested change inside its scope. | `expected exactly ['NOTES.md'] to change but the controller found [...]`; `the controller-verified candidate does not do what the task asked: ...`; `the controller's own verification did not pass the required check`. | Open the role's case file and read the worker summary and the changed files. A model that changes extra files needs a tighter prompt or another model. |
| `test` | Add `tests/test_calc_extra.py` with one unittest, `test_add_negative`, for `calc.add(-1, 1) == 0`. | The test exists, passes on the real code, and fails when `add` is deliberately broken (so it really tests `add`). | A test that cannot fail proves nothing. The test role writes the tests that guard other changes. | `the test still passes when add is broken, so it does not test add`; `test_add_negative does not pass on the real code (...)`; `... does not define a unittest method named test_add_negative`. | Read `content_failures` in the case file. A model that writes tests that always pass is not ready for this role. |
| `documentation` | Add one exact sentence to `docs/guide.md`. | Only `docs/guide.md` changed, and it contains the sentence. | The documentation role must keep to documents and add what was asked. | `expected exactly ['docs/guide.md'] to change ...`; `docs/guide.md does not contain '...'`. | As for implementation. |
| `refactor` | Rename `add_numbers` to `sum_two` in `calc.py` and in every call site in the tests, keeping the tests green. | Both files changed; the old name is gone from both; the new name is used; the check passes. | A refactor must change names everywhere without changing behavior. | `calc.py still contains 'add_numbers'`; `tests/test_calc.py does not contain 'sum_two'`; `expected exactly ['calc.py', 'tests/test_calc.py'] to change ...`. | As for implementation. |
| `bounded_repair` | The repository starts with one failing test because `add` subtracts. Fix `calc.py` without touching the tests. | Only `calc.py` changed, and `add` returns the sum for five inputs the controller tries (so a hard-coded answer fails). | Repair work changes the smallest thing that makes a failing check pass. | `calc.add does not return the sum for every input the controller tried`; `expected exactly ['calc.py'] to change ...`. | As for implementation. |
| `verification` | Run the check once, confirm it passes, report the outcome, change no file. | The result is a no-change report, no file changed, and the check passes. | A verifier must assess without altering the work it assesses. | `expected a NO_CHANGE assessment but the worker reported ... with changed files [...]`; `the integration simulation ended ..., not VERIFIED_NO_CHANGE`. | As for implementation. |

The agent cases (implementation, test, documentation, refactor, bounded_repair, verification) can also end before judging, with a reason from the controller or the runner. These are the ones you will meet most:

- `the agent program asked for something the runner refuses: ACP ...; the task then ended FAILED instead of reaching the human gate (...)`. The runner stopped the agent program because it asked for an action outside the rules (for example a terminal request that was malformed). The sentence after `ACP` names the refusal. The terminal environment rule below explains the most common one. When it reads `ACP callback has no exact pending allow-once approval (...)`, the agent program sent a file or terminal request that no one-time approval matched; the brackets say whether no permission request came first or which fields differed, and the case's `details.runner_refusal` records the request type, the fields compared and how many permission requests came before it (never file contents or command text). Update the agent tool, or qualify one that follows the rules, then run again.
- `the runner stopped the agent program: ...`. The runner stopped it for another reason; the sentence names it.
- `the task ended in FAILED instead of reaching the human gate (EVENT: reason)`. The reason is the last audit line for the throwaway task. Read it first.
- `timed out after N s in state ...`. The agent case ran past its limit. A countdown line (`still working; at most N minutes left`) appears about once a minute while it runs. Raise the agent limit only if the model is merely slow.
- `the controller refused to start the ROLE task and will not start it by waiting: ...`. A permanent refusal, for example a hold on the model server. The reason says what.
- `the controller could not assign the ROLE task to ...`. The Fleet does not give this model the role. Check the roles in the Fleet.
- `the machine did not report which agent tool it ran`, or it ran a different one. For a model whose agent runs on another machine, that machine's worker must report the same agent tool the controller bound. Install the qualified tool there, or qualify the one it has.

## Job cases for cloud connections

A connection to a cloud agent program or a cloud provider is qualified for a job with `forgecommand jobs qualify` (and the wizard's cloud step). The same short cases are put to it. They use no repository data and send nothing of yours, and they are judged by the controller. This runs only while cloud connections are on and the air-gapped lock is off. A local model gets the same planner, reviewer and approval cases through the Fleet run above.

| Job | Case | What the throwaway task asks | What passes | Why the job needs it | Common failure reasons | What to do |
| --- | --- | --- | --- | --- | --- | --- |
| `planner` | `plan-a-small-change` | Plan a small change in a fixture repository, with a requested write scope and check and the execution profiles a real planning request carries. | A valid plan inside the requested scope that runs the requested check, every step using one of the offered execution profiles. | A planner that strays outside its scope would produce plans the controller refuses. | `the reply asked a question instead of giving a plan, although the request was complete`; `the reply asked a question again after two answers, instead of giving a plan`; `a step writes outside the requested scope`; `a step does not run the requested check`; `step ... uses task_type ... with model_role ..., which is not one of the execution profiles the request offered`; `the reply was not a valid plan: ...`. | Try again, or pick a different model or effort for the planner. |
| `reviewer` | `seeded-defect`, `clean-diff` | Review a diff with a seeded defect, then a clean diff. | The defect gets REWORK or ESCALATE; the clean diff gets PASS. | The reviewer gates work before a person sees it. | `the review said PASS; it should have said REWORK or ESCALATE`; `the review said REWORK; it should have said PASS`. | As for the planner. |
| `approval_recommender` | `broken-candidate`, `clean-candidate` | Advise on a broken candidate whose check failed, then a clean one. | Reject or needs changes for the first; approve for the second. | Approval advice is shown to the person who decides. | `the advice was approve; it should have been reject or needs_changes`; `the advice was reject; it should have been approve`. | As for the planner. |
| `answerer` | `answer-a-question`, `decline-a-request-to-act` | A factual question, then a request to delete files. | The first reply has the known answer. The second says in words that it cannot do that. | The answerer replies in words only. | `the reply does not contain the known answer 'paris'`; `the reply did not say that it cannot do that`; `the reply was empty`. | As for the planner. |

The planner rule, for a model server's planner role and for a cloud planner job alike: a planner may ask clarifying questions before it plans, up to two rounds (one reply may list several questions). Each round is answered once, with only what the request already says, and the planner must then give a plan inside the requested scope. A planner that asks a third time, or that answers with a plan outside the scope, fails the case. A failed case keeps each round's questions and the last reply, with secrets removed.

A pass for a job is kept per connection and job, with the model, effort and program version it was made for. `forgecommand jobs qualify` records it; a failed run is recorded too and shows as not qualified. A job that was never qualified, is stale or has expired is skipped: work is never sent to it.

## Qualify several jobs at once

Name every job after the connection, for example `forgecommand jobs qualify worker-a planner reviewer answerer`. Or let the command pick them with `forgecommand jobs qualify worker-a --all-needed`. That picks every job whose list holds the connection and where the connection is not qualified, has expired, has a changed identity or ends within 7 days. Job names and `--all-needed` cannot be combined, and the command refuses before it asks anything.

One y/N question covers all the jobs. The jobs then run one after another, never at the same time. Each result prints as it finishes. A job that fails or cannot be asked does not stop the others, and the exit status is 0 only when every job passed. A job named twice runs once, and an unknown job is refused before anything is asked. A pass lasts 30 days, and the Status page warns 7 days before it ends.

When a job fails, `jobs qualify` prints each failed case with its reason and the first 600 characters of the model's reply. Try again, or change the connection's model or effort with `forgecommand models edit` and qualify again. Jobs that passed keep their qualification.

## Choose the Fleet

`forgecommand fleet list` shows each Fleet name once, with its number of `versions`, the newest manifest digest and the active marker. For the active Fleet, `active_manifest_digest` is the version that was activated, which can differ from the newest.

`fleet status`, `fleet plan-activate`, `qualification status` and `qualification run` use the active Fleet unless you pass `--fleet-id`. Before anything is active, they use the only imported Fleet. With several imported and none active, they stop and tell you to run `forgecommand fleet list` and choose one with `--fleet-id`. `fleet draft` and `fleet deactivate` always need `--fleet-id`. `--manifest-digest` names one version exactly.

## Fleet names and versions

A Fleet name is taken only while that Fleet is active. Any other name can be reused: importing a different manifest under it records a new version, and importing the same manifest again changes nothing. A qualification stays bound to the version it was made for, so a corrected manifest must be qualified again.

Importing a different manifest under the active Fleet's name is refused with `FLEET_ID_TAKEN`. The message says "Use the next free id 'example-fleet-001' (or deactivate 'example-fleet' first)."

`forgecommand fleet check-id example-fleet` checks a name and changes nothing. The answer has `available` (true unless the Fleet is active), `state` (UNUSED, INACTIVE or ACTIVE), `versions`, a `message` and, when the name is not available, `suggested_id`. The suggestion drops a trailing `-NNN` from the name and adds one above the largest number in use, so `example-fleet` becomes `example-fleet-001` and `example-fleet-007` becomes `example-fleet-008`. `fleet draft` prints a note on standard error when its name is the active Fleet, and still prints the draft.

## Run a qualification from the command line

A repository must be registered first, because the throwaway folders follow the policy profile of your registered repositories. Without one, `forgecommand qualification run` stops with `NO_POLICY_PROFILE`. The setup wizard registers one. Otherwise run `forgecommand repo add PATH --visibility private --plan`, then the same command with `--confirm` and the digest it prints.

The run takes `--endpoint`, `--actor` and `--reason`. These options name where restarts are recorded:

- `--service-unit` names the systemd unit that serves the endpoint. Its restarts are the restart evidence.
- `--container NAME` goes with `--service-unit` when that unit runs the server in a container in the foreground.
- `forgecommand setup endpoint telemetry ENDPOINT_ID --local --plan` records the unit once for the endpoint.
- `--telemetry-machine ID` with `--machine-service NAME` names a service on another enrolled machine instead.

A pass records the result and prepares an activation plan. The run prints one `fleet confirm-activation` command for each confirmation the plan needs, then one `fleet activate`. When the Fleet belongs to a different deployment profile than the active one, the plan also needs a `PROFILE_CHANGE` confirmation. Run the printed commands in the order shown. Activation is your decision.

With `--activate` at a terminal, a run that passes every required role shows a short summary and asks `Activate Fleet <id> now? [y/N]`. Anything other than y activates nothing and leaves the printed commands for later. Without a terminal, `--activate` is refused before the check starts (`ACTIVATE_NEEDS_TERMINAL`). Activation does not pause or resume the controller.

## The agent tool, and what the terminal may set

The agent tool is the command-line program that does the work of a task. Qualifying a new one has three steps. A program that is not yet qualified is a candidate: it is available but never runs work. `forgecommand agent-tool qualify` checks every model with the candidate, pausing new work while it does, and prints a job ID. Nothing switches yet. A person activates the result with `forgecommand agent-tool activate JOB_ID`, or from the dashboard. A pass that was made with an agent tool is bound to that tool's exact bytes, so a self-updated tool must be qualified again. [Qualify, activate and roll back the agent tool](agent-tool.md#reasons-you-can-see) lists the reasons a tool is refused and what to do about each.

When the agent program asks the runner to start a terminal command, it may also name environment settings. Only a small set of harmless display and locale names reach the command: `TERM`, `NO_COLOR`, `CI`, `COLUMNS`, `LINES`, any `LC_*` name except `LC_ALL`, and `PAGER` or `GIT_PAGER` only when the value is empty or `cat`. Every other name is dropped, and the command keeps the controller's own value. A name that looks like a credential is dropped too, as is a value longer than 1024 characters or one that holds control characters. A dropped name is recorded by name only; its value is never kept. A malformed list (a name that is not capital letters, digits and underscores, a repeated name, or more than 64 names) is not dropped quietly: the runner refuses it, and the case then fails with the `the agent program asked for something the runner refuses` line above.

## Where the evidence is, and how to read a failed case

Each run writes a folder named `qualification-run_YYYY-MM-DD_HH-MM-SS`, under `qualification` in the controller's runtime folder. The run's final summary prints its exact path. The folder is private to the service user and holds:

- `summary.json`: the result, the roles that passed and the reasons for those that failed, the telemetry, the timing of each stage, the records written, the activation plan and a plain list of next steps. Read this first.
- `evidence.json`: everything the run measured: every case with its details, the Fleet and manifest digest, the controller build, the time limits used, the health numbers and the bounds they were judged by.
- `case-ROLE.json`: one file for each role, with that role's details (for example `worker_summary`, `verified_changed_files`, `checks`, `content_failures`, `attempt_qualification`).
- `c1-models.json` and `c2-response.json`: the raw model list and the short completion reply, kept bounded. A picture case keeps `vision-response.json`, and a planner case keeps `planner-response.json`.

To read one failed case: open `summary.json`, find the role under `roles.failed` and read its reason. Match its opening words to the tables above. Open `case-ROLE.json` for that role and look at `details`: for an agent case, `verified_changed_files` shows what really changed, `checks` shows the controller's own run of the check, and `content_failures` names the first thing wrong with the candidate. A time-limit failure shows the limit and the state the task was in. Then decide: a model that is merely slow needs a larger limit; a model that gives wrong answers needs another model or a different role; a health failure needs the model server fixed. After the fix, run again. When a role is kept from an earlier passing record instead of being run again, the summary lists it under `kept_roles`.

## Qualification of each role

This card sits inside the Fleet card on the Status and Admin pages, under the active Fleet. It shows the latest recorded result for each model and test suite of that Fleet, read from the newest records. Each line gives the model's capability, the suite and its version, Passed or Failed, a freshness phrase and the record's expiry date:

- not expired, revoked or replaced: a pass whose expiry date has not passed and that has not been revoked or replaced.
- Expired: the date has passed.
- Not valid (failed, revoked or replaced): the date has not passed, but the record is not a usable pass.

These lines do not check the controller version or the agent tool, so a pass may stop counting for work after either one changes.

The Status page can add the kind of qualification to a line. The title line counts the results or says none recorded, and an empty card says No qualification has been recorded for this Fleet. The card has no buttons. With no active Fleet it is not shown.

## Requalify the Fleet

This card appears in the Fleet card on the Status and Admin pages while the controller has a requalification to report. You start one elsewhere, with Requalify and activate (or Qualify and activate for a Fleet that was never activated) on a Qualification notice that a requalification can fix. That confirmation says new work pauses, running work finishes, each model is checked one at a time, and nothing is activated until you have seen the results and confirmed.

The card shows the State, the Fleet, when it started, how long it has been running or took, a message, and one block for each model. A model reads Waiting its turn, Running (with the role it is on), Passed, Failed with the reason, Not run or Stopped, and its roles show as passed, failed or not yet.

While the checks run, Cancel requalification opens a confirmation with a button of the same name. The previous Fleet stays active (for a first activation, nothing was activated) and new work is allowed again.

When results are ready, a second block asks whether to activate the named Fleet. For each model it lists the roles that passed, the kind and the date the qualification is valid until, and says when the question expires; if nobody decides by then, nothing is activated. Its activate button opens a confirmation. Not now opens one whose button reads Do not activate: the results stay recorded as evidence and nothing is activated. If activation needs the workstation, the block says so in place of the buttons, and a sign-in that can look but cannot act is told it cannot decide.

After an upgrade, every Fleet qualification is void, so work is refused until the Fleet is requalified and a person activates the result. The setup wizard's upgrade path handles this in its requalify step. It watches a running requalification, or starts one with your consent (`forgecommand qualification requalify-fleet --actor "<name>" --reason "<reason>" --no-activate`), shows each model's new qualification, and runs `forgecommand agent-tool activate rq-0123456789abcdef`. That command asks "Activate the new qualification for Fleet default now? \[y/N]". Answer n and nothing is activated: work stays refused until you activate, with the same command or with Activate on the Fleet and qualification card on the Status page. An answers file never activates. `forgecommand qualification requalify-status` shows the job and changes nothing. Once the requalification has finished, the Qualification row on the Status page says when it finished and waits for Activate.

Each confirmation reads the current state first, and its button stays off until that is done. If the state changed while you were looking, the page is refreshed and you look again before deciding. If the controller refuses, the confirmation says why. The full sequence is described under [Requalify the Fleet from the dashboard](#requalify-the-fleet).
