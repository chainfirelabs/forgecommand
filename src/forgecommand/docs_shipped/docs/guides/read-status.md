# Read the Status page

Check that the machine is healthy, see what is running, and follow a count to the work behind it.

## Status

The **Status** page shows counts and health for this installation. A note beside the title says when the page was last updated, and **Refresh** reads it again. See [How fresh it is](#how-fresh-it-is) for what happens when a read fails.

## The safety bar

At the top of every page the safety bar says what the controller is doing in words: Running, Paused, Draining or Emergency stop. The one-line health summary beside it says Healthy, Attention or Problem, and links to this page when something needs a look.

The state can also read Paused, workers draining. The switches (Pause dispatch, Resume dispatch, Drain workers, Resume workers, Emergency stop and Clear the emergency stop) appear only if your sign-in is allowed to use them, and each shows only the one that applies now. Each opens a confirmation that says what it does and asks you to confirm first; clearing an emergency stop also asks for a reason.

## The mode on the safety bar

The bar also names the controller's mode in words, read from the controller's own report each time the bar refreshes. In shadow mode it reads Shadow: nothing is pushed, published or deployed. Another mode is named as a mode, for example Mode: branch push. When the controller has not reported its mode, the report failed or timed out, or it is more than two refresh intervals old, the bar says Mode unknown. It never shows a mode it cannot confirm, and Mode unknown is not a promise that anything is safe. When the health summary says Attention or Problem, it links to the Status page. When it says Healthy, there is nothing to follow.

## When the controller does not answer

A read the page makes has a 20-second limit. If an answer stalls, the page treats it as a failed read. The data stays on screen but is marked out of date, the next refresh still runs, and the bar's mode turns to Mode unknown. Reading a request's review and a diff gets 60 seconds, because the controller runs Git to answer them.

A download is timed by its pauses. The answer must start within 20 seconds, and after that no pause may last 20 seconds. If a pause is too long, the page saves no file and says "The download did not finish in time, so the file was not saved. You can try again."

A change you confirm has a 60-second limit. When it gets no answer in time, the page says the outcome is unknown: the change may or may not have been done. It never says failed and never sends the change again by itself. Select Refresh and look first. From the same page, within 15 minutes and until the page is reloaded, sending the same change again counts as the same request, so a change that went through is not done twice. After a reload, in another tab or later, a new key is used and the change may run again. A change that carries a password or a code is never kept this way. Look, and send it again only if it was not done.

## The top of the page

Below the title, four count cards and a Health row come first, then the cards that open and close.

- Four count cards: Canceled, Waiting to start, Needs a fix and Waiting for a person. Each shows a number and is a link to its own view (see Follow a count). The cards count work, not health. When any health row is at Attention or Problem, a button under them says so, "Health Problem: See Summary" or "Health Attention: See Summary", and opens the Health summary card.
- Health: the Controller, Workers and Models cards, described below.

Everything on the Status page comes from the controller's saved records and read-only checks of the machine that runs ForgeCommand. A worker that reports success has not had its work item accepted, and a local simulation publishes nothing.

## Health

Each of the three cards has a state word and a short explanation. A card says Unknown when the controller did not report what it needs, and Not available when it has not been read successfully.

When an area that neither Controller nor Models covers is not OK, such as Disk and memory, a line under the cards counts and names those areas. Its **See the health summary** button opens the Health summary card.

## Controller

The card says Running, with "Accepting work. The database integrity check passed.", only when the controller's row is healthy. When one step keeps failing, the line says which step and names the task it is for only if you may read that task; otherwise it says "for one task". An administrator also sees "The task the failing step is for:" with a link to it. When the row is not healthy, the card shows its state word, the most serious reason, the controller's version, database schema, integrity check and rollout mode, and what to do. The reasons include a failed or unread integrity check, an emergency stop, a pause, draining workers and failed worker runs that nobody has acknowledged.

**Technical details** lists the version, database schema, integrity check, rollout mode and the three switches. A signed-in reader may also see when the input reader ceiling was last reached.

## Workers

The word is the first of these that applies:

- how many running workers may be stuck;
- how many machines are online;
- when there are no machine counts, how many model slots are in use, or No model slots.

The explanation says how many workers are running. With machine counts it also gives the model slots in use, and it mentions machines that have no usable contact time. The card is marked for attention when a worker may be stuck, a machine is not counted as online, or, without machine counts, there are no model slots. If a worker may be stuck, look at Workers and capacity. **Open the Agent Map** goes to the map; the read-only listener, which has no sign-in, does not show the link.

## Models

The card covers the health summary's rows for model servers, qualification, planning, cloud connections, each job and any API key that needs attention. It says Ready only when all of the rows reported are OK, and then repeats what the model server and cloud rows say. Otherwise it shows the state word, explanation and next step of one of the most serious rows, with a Problem ranked above Attention. It says Unknown when there is no model server row.

## The cards

Every card starts collapsed. Its title line shows its state in words, with a mark beside anything that needs attention. Select the title line to open the card.

## Health summary

The title line says OK, Attention or Problem, followed by "Everything is healthy." or by how many areas need attention and the names of up to three. Inside, each area has its own row, such as Controller, Model servers, Qualification, Access tokens or Disk and memory. The Cloud connections row reads "Cloud connections: off", "Cloud connections: locked off (air-gapped)" or, when they are on, for example "Cloud connections: on, 2 repositories may use them". A row gives a state word, a sentence and, where there is one, what to do and a command to run on the workstation. Some rows add detail, such as each model server's last check or the qualifications in force. The Model servers row is judged against the controller's configuration as it is now, so a model server you declare or rename while the controller runs is counted at its next health check, with no restart. When a model server is unavailable, the row gives the cause the controller recorded, when it recorded one, and notes that a busy one-slot model server can miss a check and answer at the next one. The controller re-checks every minute. To see the model server check yourself while the controller runs, run `forgecommand doctor` on the workstation. The Worker activity row says "1 running worker may be stuck: no activity for more than 10 minutes." and counts only running workers you may read, so the top bar and the Workers card give the same number. When none has been quiet that long it says "No running worker has been quiet for more than 10 minutes." A line about an interrupted request names its task only to a reader who may read it; to anyone else it says "for a task". If the controller reports no rows, the card says so.

A button appears on a row only if your sign-in may take the action:

- Controller: when unacknowledged failed worker runs are the most serious problem, **Acknowledge the failed worker runs** opens a confirmation with a reason already filled in, which you can change. **Acknowledge** marks every such run as seen. The runs and their preserved results are not deleted.
- A job row whose agent command-line tool needs qualifying, for the first time or again: **Qualify…** opens a menu with a checkbox for each job that lists the tool, with the jobs that need it checked. **Qualify selected** opens a confirmation. Once you confirm, the tool is asked a few synthetic questions for each chosen job, one job after another, using the account it is signed in with; no repository data is sent. **Close** leaves the menu and **Cancel** leaves the confirmation. A local model gets no such button.
- Qualification: when a requalification can fix the notice, **Requalify and activate** or **Qualify and activate**. When it cannot, the row says why and lists **What to do**. A device without the permission is told that it can look but cannot act. While a requalification runs, the row says it is in progress. The confirmation is described under Fleet and qualification.

## Cancellation log

This section sits between the Health summary and the Fleet card, and it does not collapse. It lists up to 25 canceled or failed events, newest first, found in the controller's latest 2,000 audit records. **All**, **Canceled** and **Failed** choose which of them show.

- When and Request: the time, and the request's name, which links to the newest message about it in its project's thread when you can read that project. A canceled request reads A request, and an event that names no work item reads Not recorded. Everyone who may read the task sees the name. If you are signed in with an administrator account that may use the Admin page, an entry about a single task usually shows the task id under the name too, as a link that opens [Task details](#task-details). A task with no stored name is shown by the first line of its objective.
- Outcome: a cross and the word Canceled when a person or an automation principal stopped the work, or a red warning mark and the word Failed when a check or a worker stopped it.
- By: who canceled it (an account name, A person or An automation principal), or Controller for a failure. Not recorded means the record does not say.
- What happened: the reason that was given, or a sentence about the event. Older records may give no reason.

For work you may not read, the table says a task in a project not shared with you, and By says Someone. An empty list says Nothing canceled or failed in the latest records. When more than 25 match, a note says Older entries are in Recent events. If the log has never been read successfully it says Not available.

## Fleet and qualification

The title line names the active Fleet, or says that none is active or recorded, and adds where a requalification stands. Open the card to see:

- The active Fleet: its version, deployment profile, activation time, state, and each endpoint with its roles, its tier, its max risk and its slots (for example "tier basic, max risk LOW, 1 slot"). A server whose max risk is below a request's risk takes none of those requests, so a request at the default risk MEDIUM waits when every server is at LOW. The planner, reviewer, approval_recommender and answer roles are also jobs, and a note under the roles names the ones the Fleet holds. A job asks the models on its own list in order, so an endpoint with one of these roles does that job only when it is on the list and nothing before it can be used. If you can see the [Jobs and their model lists](#jobs-and-their-model-lists) card, the note also says what is first on each list now, for example `Planner: Cloud agent (cloud-agent)`, and has a link that opens that card.
- **Changing a model**: for each endpoint, whether it is held and how many jobs are running on it. **Prepare to change the model** holds an endpoint so no new work is sent to it; running work is not stopped. While it is held for that change, the card says whether it is safe to swap and lists the commands to run on the workstation, and **Cancel the change** asks to lift the hold. Another kind of hold has **Release the hold**. Either way the controller lifts it only if the model server is still the one the active Fleet qualified. After a failed model change, an administrator on a device that may hold or release a model can also see steps for restoring the previous one.
- **Qualification of each role**: the latest result for each model and test suite, or a line saying none is recorded.
- A closed list of inactive Fleets, when there are others.

With no active Fleet the card says so. If the Fleet cannot be read, it says that these details are missing, not empty, and tries again.

While there is a requalification to report, **Requalify the Fleet** shows its state, how long it has been running or took, and each model's progress, with **Cancel requalification** while the checks run. When every role has passed and a decision is needed, a second block shows the results and when they expire, with a button that activates the named Fleet and **Not now**. If activation has to be confirmed at the workstation, the block says so in place of the buttons.

To start a requalification, use the Qualification row of the Health summary, which has the button when one can fix the problem and otherwise says what to do. A held endpoint that is being changed can offer it too.

Each of these actions opens a confirmation that says what it will do. Its button names the action and stays off until the current state has been read; **Cancel** closes it. The bullets under [Qualification needs attention](admin-page.md#qualification-needs-attention) describe what confirming a requalification does. A button appears only if your sign-in may take that action. Without permission to hold or release a model, the card says this device can look but cannot act. The read-only listener, which has no sign-in, shows no requalification progress or results. The Admin card of the same name adds case time limits and notices of its own; see [Fleet and qualification](admin-page.md#fleet-and-qualification).

## Jobs and their model lists

This card appears only to a signed-in person whose sign-in may change the job lists. The title line counts the jobs and says whether work is waiting for any of them. Inside, Planner, Reviewer, Approval advice and Answerer each have a smaller card of their own. A job tries the connections on its list in order. When none can be used, planning, review and answering go to a person. Approval advice is different: no advice is shown, and the person deciding on the work does so without it.

The card holds only these four jobs, the ones the controller asks a model for directly. Implementation, test, documentation, refactor and verification are worker roles. The model servers of the Active Fleet do that work, and a line at the top of the card says so, with a link that opens the [Fleet and qualification](#fleet-and-qualification) card.

Each job's card shows:

- its list, or that nobody is assigned;
- for each entry, whether it is in use, ready or not used now, the reason, and when a usable qualification ends;
- work that is waiting for the job, with links to the items you may open;
- a qualification that is running or waiting its turn, and the outcome of a finished one.

**Change the list** opens a form with five places, from Entry 1 (tried first) to Entry 5. Choose a connection or (none) in each, then select **Show what would change**. The confirm button, which reads Change the list, or Clear the list when you chose nothing, stays off until you have done that, and turns off again if you change a choice. The controller refuses a connection that is not qualified for the job, a list that would change nothing, and settings that changed after you looked. **Cancel** closes the form. With no model connections yet, selecting **Change the list** only says that an administrator adds them first (see [Model connections](admin-page.md#model-connections)). If the stored settings cannot be read, the card says so and has no **Change the list** button.

A button that reads Qualify and the connection's name appears for an agent command-line tool or hosted API on a list that cannot be used now or whose qualification ends soon, unless the problem is its stored key. Its confirmation says what will be asked: a few synthetic questions, using the tool's signed-in account or the hosted API's stored key, with no repository data. A pass lasts 30 days. **Qualify it now** starts the questions in the background, and the job's card shows the progress and then the result. The controller refuses while cloud connections are off, while the air-gapped lock is on, or while that connection is already being qualified for the job. A local model has no such button, because it is qualified through the Fleet.

## Workers and capacity

The title line gives the model slots in use and the number of workers running. It adds how many may be stuck and how many of the last attempts did not succeed, and the card is marked for attention if there are any of either. A canceled attempt does not count as one that did not succeed. Inside, **Slots in use / limit** gives the slots in use and, when the controller reports it, the most workers it allows at a time. Running now and the last 10 attempts follow. The card has no buttons.

## Running now

The table has up to 50 workers that are running or suspended, the earliest started first, with the columns Task, Role, Capability, Started, Running for, Last activity and State. The state is in words, such as Starting, Running the task, Waiting for the model server or Paused while its machine is unreachable.

Last activity says how long ago the agent reported progress or the worker checked in. After more than 10 minutes without either, it says there has been no activity and the worker may be stuck; a paused worker is not marked this way. For your own or shared work that is marked, the task name links to its thread when there is one, and a next step says to open the task and choose **Cancel** there. If Cancel is refused because the run has ended, see [a run that is stuck](cancel-with-a-reason.md#when-cancel-refuses-a-run-that-is-stuck).

For work you may not read, Task says a task in a project not shared with you. The row still shows the role, capability, start, running time and state, but Last activity says not shown, and the page never counts it as one that may be stuck. An empty table says No worker is running right now.

When more than 50 workers are running, a line under the table says that only the 50 listed ones are shown and that the count of workers that may be stuck covers only them. The title line of Workers and capacity then says more than 50 workers running and puts at least before a stuck count, and the Workers card at the top words its counts the same way.

## Last 10 finished or failed attempts

The ten attempts that ended most recently, newest first, with the columns Task, Attempt, Outcome and Finished. The outcome says that the worker reported it finished (the controller still checks the result), or that the attempt failed or was canceled, the worker could not be started, its result was rejected, or it was abandoned because its machine stopped answering. For work you may not read, only the finish time is shown. With no finished attempt the card says No attempt has finished yet.

## Recent events

The title line says how many events are shown and whether more exist. The list holds up to 100 events, newest first, taken from the controller's latest 2,000 audit records. Each has its time, kind, record number and a sentence about what happened.

**Show** picks one kind. All important events leaves out routine bookkeeping, which you can pick on its own. Sign-in activity is offered only to administrators. A sentence about a task you may read names the step by its title, as in `A worker started (step "Resize product images").` An administrator account reads the task id instead, as in `A worker started (T-1).`, and if that sign-in may use the Admin page, the id is a link that opens [Task details](#task-details). Before the first account exists, a signed-in device and anyone on the read-only address read the title too. A task with no stored name is shown by the first line of its objective. An event may have **Open in its thread**, for a project you can read, and some sign-in events have **Technical details**. For work you may not read, the sentence does not name the task or project.

An empty list says No important events were found in the latest records, or, with one kind picked, No events of this kind were found in the latest records. When there are more than 100, the last line says More events exist than the 100 shown.

## Task details

Task details is a panel over the Status page that shows one task in full, including where the controller recorded its files. An administrator opens it by selecting a task id in Recent events or in the Cancellation log. You can also go to `/status#task=TASK_ID` on your dashboard's address, with the task's id in place of `TASK_ID`.

Only an administrator account is shown the details, on a dashboard address where you sign in. The links appear only if your sign-in may use the Admin page, so an administrator's read-only device gets no link, although the address above still opens the details there. Anyone else who opens the address reads "Task details are shown only to a signed-in administrator." So does a signed-in device before the first account exists, and anyone on the read-only address, which has no sign-in. An id the controller does not have reads "The controller has no task with this id that you can read." to an administrator.

The same link appears elsewhere for an administrator. When the controller refuses a request about a task on the Work, Review or Agent Map page, the message is followed by a line saying what to do and a link, "Open this task's details", to that task. Anyone else sees the refusal message alone. In the stopped-work timeline on Work and Review, each sentence names the task by its id in brackets, for example "(T-12)", and an administrator can select the id to open the details. Everyone else reads the id as text. A refusal recorded on a task that is ready says "planned task" and the id.

The panel has these parts:

- Task: title, id, state, risk, project, repository, step, plan, request, attempts used and times.
- Current attempt: its status, times and commits, with its run, lease and job on a machine when there are any.
- Holds and waiting: any hold or pause, who set it, why the task waits and which steps it waits for. A person or machine is named in words, such as "a local account on this machine (user id 1000)", and not by its recorded name.
- Last problem: why it stopped, the failing check and its output, what the worker said, the last retry decision and failure record, and the last action that did not go through, said as a sentence such as "Approving the task failed."
- What to do next: the help the controller offers and, when it names one, a command. For a held task with no other help, it gives the controller's sentence for that kind of hold.
- Files it may write.
- File locations: the repository checkout and, for the newest attempts, the working copies, result files, run folders and logs, command output and integration working copies.

A long list is cut short, and the panel says so for blocking tasks, files it may write and file locations. The locations come from the controller's records, so a file may have been removed since. The controller removes text it recognizes as a secret, but it can miss a secret in a form it does not know, and the panel does show file locations. Take care before you share what is on it.

The panel reads the task when it opens and does not refresh itself. To read it again, close it with **Close** or the Escape key and open it again. It changes nothing. If the controller cannot put the details together, it says "The controller could not read the details of this task." A task id with a `/` or `@` in it stays plain text and has no panel; use [the command line](administer-from-the-cli.md#look-into-one-task) for that task.

## Exact work counts

The title line gives the total number of requests. Open the card for the number in each state that has any, such as Waiting to start or Waiting for your decision. A step that a person approved in shadow mode counts as Approved, not merged instead of waiting for a decision. The counts for Waiting to start, Needs a fix, Canceled and Waiting for your decision are links (see [Follow a count](#follow-a-count)).

A Saved line gives the time the numbers were collected and the audit record they reach. The link to the controller snapshot at the bottom gives the same data in machine-readable form. With nothing to count, the card says There are no requests to show.

## Active work

These are the tasks that have not been accepted, failed, been canceled or become ready for manual publication, so waiting and blocked ones are included. The card lists up to 50, the most recently updated first. The title line gives the number listed, such as 7 tasks in 2 requests, and adds (more exist) when the list is cut off.

The tasks are grouped by the request they came from. Each request has a heading that opens it, with the number of tasks and how many are being worked on. Tasks that are not from a request you can open come last, under their own heading. Each task row gives the Repository, Controller state and Retry position (the current attempt out of the limit). The name opens the newest message about the item in its project's thread, with a separate Review link when there is a review. A ready item that cannot start shows "Cannot start yet" in its Controller state cell, above the line that gives the reason. Without a thread link, the name opens the review or the part of the Work page that lists what needs you, or is plain text. For work you may not read, the name is replaced by a task in a project not shared with you, and Repository and Retry position say not shown.

An empty card says There is no active work right now. When you arrive from a count (see [Follow a count](#follow-a-count)), the filter covers only the rows listed here, and it says No active task is in this state right now if none match.

## Integration and publication

The title line counts the integration records and publication records listed. Inside are two lists, each newest first and holding up to 50 records. When a list is cut at 50, its half of the title line says at least, as in at least 2 integration records. The card has no buttons.

- Integration: each record shows its identifier, whether it is a Local simulation or has a Local integration status recorded, its Recorded status and its Request. A local integration that checked a result with no change reads Checked: there was no change to integrate, and one that was stopped part way reads Closed before it finished.
- Publication: each record shows its identifier, a heading taken from its newest receipt, Receipt state and Request. The headings are listed below.

A publication record has one of these headings:

- No publication recorded yet. Nothing has been recorded, and Receipt state reads Nothing recorded yet.
- Reported as published, not yet verified. A person confirmed it and the controller has not checked.
- Published: the approved commit was seen at the target. The check found the approved commit.
- Publication not confirmed: a different commit was seen at the target. The check found another commit.
- Publication not confirmed. The check could not tell.
- Publication state not recognized. The page does not know the receipt state.

For work you may not read, a record says only that it belongs to a task in a project not shared with you. An empty list says No local integration records are available or No publication records are available. A list that is cut off says Showing a bounded subset of saved controller records.

## Follow a count

1. Select a card at the top of Status, or open Exact work counts. Canceled, Waiting to start and Needs a fix have their own addresses, so the Back button returns to the page you had. A number that cannot be read says Not available, never 0.
2. Waiting for a person opens the Work page at the part that lists what needs you.
3. Waiting to start and Needs a fix open Active work showing only the tasks in that state. Select Show all active work to clear the filter. These two views add a Why column that says in one sentence why each item has not started or why it needs a repair; Not recorded means the record does not say.
4. Canceled opens the [Cancellation log](#cancellation-log) with Canceled selected.

## Read progress in the terminal

`forgecommand status`, `forgecommand task list`, `forgecommand workers list`, `forgecommand blockers`, `forgecommand events` and `forgecommand metrics` show the same facts without the page. `forgecommand task show TASK` names what one task is waiting for.

What the states mean and what to do:

| State | Meaning | What to do |
| --- | --- | --- |
| Queued or ready | Not started yet. `task show` names what it waits for. | Follow the reason. If new work is paused, resume it. |
| Running | A worker is running the task. The step shows when the agent last reported progress. | Wait. If the step shows no activity for more than 10 minutes, add a direction or cancel the task. |
| Blocked | The work is blocked by controller state, policy or a machine that cannot be reached. | Open the task and follow its next action. |
| Failed | The work failed a controller check and is not retried automatically. | Keep the worktree and read the evidence before you retry. |
| Human approval required | A person must decide whether to accept the change. | Read the summary and the diff, then decide. |
| Ready for manual publication | The controller has not published anything. | Use the guarded publication commands if you choose to publish. |
| Canceled | Canceled on purpose. Partial state was preserved. | Look at the preserved work before you retry or clean up. |

## How fresh it is

The page refreshes itself every few seconds while you are looking at it and pauses while the tab is hidden; after errors it waits longer between tries. Updated N s ago beside Refresh tells you how fresh it is, and the page says which part is missing if a refresh fails.

## Detail unavailable

This notice appears above the Exact work counts card when the controller snapshot cannot be read. The snapshot supplies the four count cards at the top and the Exact work counts, Active requests, and Integration and publication cards.

The notice gives a reason, such as a refused access token or a controller that did not answer. It then says either that it is showing the last successful snapshot, with its time, or that no snapshot is displayed. In the first case the numbers and lists are the old ones and may be out of date. If no read has ever worked, the count cards say Not available, and the Exact work counts card says the work counts could not be loaded. Select **Refresh** to try again; the notice goes away after a successful read. When the token is refused, the Access token needed panel also appears so that you can enter another one.

## Load your own documents

If you may change documents, the Docs page has a Sync button beside Refresh. It loads the documents directory on the controller and says in one line how many documents were loaded, and how many were unchanged or withdrawn. If some were not loaded because of problems, the line says how many and ends with a link, See the sync log. It opens Last sync log above the guides: a line saying when the run finished, who ran it and how many documents were loaded, refused, withdrawn and unchanged, then a table with the columns File, Line, Rule and What happened. The table lists more than the problems. Its Rule column shows entries such as run, loaded, unchanged, withdrawn and refused, and for a finding in a file, the rule the file broke. The log is always that of the newest run, so after a later upload or removal it shows that one. Only people who may load documents can open it; a document that was not loaded keeps its last good version. People who may only read never see the button. A script can also add one document through the API; the access and intents reference describes the request.
