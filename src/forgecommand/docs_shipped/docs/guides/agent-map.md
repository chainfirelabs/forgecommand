# Use the Agent Map

See who is doing what, move around the map, and read its colors and icons.

## Agent Map

The page draws a Controller card at the top once there is something to show. Under its name it says "Owns the records". It reads Online, Draining, Paused, Paused, workers draining, Emergency stop or Unknown. If the controller stops answering, the last state stays on the card and is marked as last known. You cannot move or select this card.

The map reads again about every 10 seconds while the browser tab is visible, and less often after failed reads. Refresh reads it at once. A failed refresh leaves the last map on screen and says it may be out of date. The page also says so when you are not signed in or your sign-in cannot read the map. A map holds at most 500 nodes and 2,000 connections, and a note tells you when some work is left out.

## Open the map

Agent Map appears in the sidebar for people allowed to read work. The map shows the controller, configured agents, requests, plans, tasks, attempts and machines as cards, and how they relate as lines. Agents that are not answering are hidden until you choose Show disconnected (a button at the top right); the line above the map always says how many are hidden. An agent that is not answering while work in progress depends on it is never hidden: it is shown in red, and its card says work in progress depends on it. Use Show to choose Current work, Completed work or History, and Project to narrow it (All projects removes the filter). Work that depended on a hidden agent stays visible, with a short dashed line labeled "agent disconnected". History also offers a Since date, at most 89 days back. When there is nothing to draw the map says Nothing to show for this choice yet.

## Move around

1. Drag the background to pan, and scroll or pinch to zoom (25% to 400%), or use the Zoom in and Zoom out buttons.
2. Select Fit to view to see everything.
3. Drag a node to place it where you want it. Your arrangement is saved for you; Reset layout puts the automatic one back.
4. Select a node to see its Details panel: identity, recent activity, skills and connections, and the actions that fit it (Close puts it away). Shift+F10, or the menu key, opens a node's menu, which holds Show details, Copy task id (for a task) and the same actions as the panel. When a line carries a number, selecting the number opens What this line stands for. The map scrolls the selected card into view, and does so again after the window is resized. A page address ending in `#task=TASK_ID` selects that task, and changing the id in the address of an open map selects the new task. If you have to sign in first, the id is kept.

With the keyboard, Tab reaches every node, the arrow keys move to a neighbor, Enter opens the details and Escape closes them. On the card whose details are open, the arrow keys move that card instead (hold Shift for bigger steps). List view shows the same information as two tables, Nodes and Connections. How to use the map, under the key, repeats these steps.

## How to use the map

This panel starts closed. Select its title to read a short reminder about the mouse, the keyboard, hidden agents and actions. It has no buttons.

A card moved with the arrow keys is saved in its new place the same way as after a drag. Space opens the details just as Enter does. Right-clicking a card, or selecting its "…" button, opens the same menu as Shift+F10. A card for a task in a project not shared with you cannot be moved.

Reset layout asks for no confirmation. If your sign-in cannot change saved layouts, or the controller does not confirm the reset, a note above the map says so.

## The details panel

Select any card except the Controller card to open its details. The panel starts with the card's name, kind and state. A task you can read also shows Blocked or stopped and Needs a person, plus Who stopped it and Corrected plan when they apply. A task or attempt card has a link when there is a page for the task: Open the review page for this task, or Open what needs you on the Work page.

## Identity

Every card's panel has this list. A row appears only when the controller sent a value for it.

- Task: Project, Request (if you can open that request) and Attempt number.
- Attempt: Attempt, Attempt number, Dispatch, Lease, Worker, Model, Kind of tool, Machine and Capability.
- Plan: Plan and Project. Request: Request. Set of work: Set of work and Group.
- Configured agent for a job: Job, Connections, Model, Kind of tool and Endpoint.
- Configured agent for a worker capability: Capability, Endpoint, Model, Kind of tool and Machine.
- Machine: Machine and Kind of tool.

A card with none of these says No identity fields are recorded for this item. For a task in a project not shared with you, the list only says that nothing more about it is shown to you.

## Recent activity

Times in your time zone, on every card's panel. A task can show Last updated, and Last activity while it is running. An attempt can show Started, Completed and, while it is running, Last activity. A plan shows Created and a machine shows Last contact. Otherwise the block says No times are recorded for this item.

## Skills and connections

Only a task you can read has this block, and it describes the task's latest attempt. Each skill is listed with its name and the reason it was given. Each tool connection also says loaded or not loaded. A task that has not started says No attempt has started yet, so nothing has been given to this task. With nothing to list, the block shows the controller's note about unresolved skills, or This task was given no skills or tool connections. If the record of the latest attempt cannot be read, it says What the latest attempt of this task was given could not be read. The list covers skills and tool connections only, not access to folders, and the block says so under it. The block has no buttons. If the controller does not answer this read, the block does not appear.

## Actions

Task, attempt and set of work cards can offer these buttons, and a card's menu offers the same ones. Which appear depends on your sign-in and on the work:

- Steer…: a running task whose request you can open. You write a direction, which applies to the whole request, and can check a box to interrupt the running step now.
- Hold…: a task that has not ended, is not already held and has no cancel pending. It stops new steps from starting but does not pause the running agent. You choose Let the running step finish or, if a step is running, Interrupt it now. A reason is optional.
- Release hold…: a held task. A reason is optional.
- Release plan…: offered to an administrator with a live admin session, for tasks held because a plan template confirmed a HIGH or CRITICAL plan. The dialog lists the held tasks and asks for a reason.

A hold changes no task state. While it stands, no step starts for the task: a held queued task stays queued, and a held ready task stays ready and is not chosen. A step that is running keeps running, unless you chose Interrupt it now, which cancels the attempt, keeps its partial work and puts the task back to queued, still held. A retry or rework of a held task is accepted and waits, and Cancel still works. Tasks that depend on a held task stay queued, because a step starts only once every step it depends on is accepted. They go on when you release the hold and the held task is accepted. Canceling a task does not cancel the tasks that depend on it either: they stay queued and are never chosen, because a canceled task is never accepted. The one exception is an environment execution, whose queued parts that wait on a canceled part are canceled too, the next time the controller advances it. A task that is accepted, ready for publication, canceled or failed is no longer held. The emergency stop, pause and drain are separate controls. Status, `task show`, the request card and this map describe a hold as "Waiting: held by a person".
- Cancel the task…: a task that has not ended and has no cancel pending. It is the same action as on the Work and Review pages: the work already produced is kept, and a reason is required.
- Declare the run ended…: offered to an administrator when the controller finds that the program running the step is gone but the task still holds its slot. It checks again when you confirm, and a reason is required.
- Respond…: a stopped task with a cause, unless it was accepted, canceled or approved and waiting for publication. You write directions of up to 1,000 characters for the next attempt or a corrected plan. If the cause is not known, the dialog refuses and tells you what to do instead.
- Stop the whole set…: a set of work that is not finished or canceled, on its own card and on its tasks and attempts, if you can read every project in it. The dialog lists the steps it will stop and asks Why are you stopping the set? (required, up to 500 characters).

An earlier attempt offers none of the task actions, only Stop the whole set… where it applies.

Each button opens a dialog that reads the current state from the controller first. Confirm with Send the direction, Hold the task, Release the hold, Cancel the task, Declare the run ended, Send my directions or Stop every unfinished step of the set; Cancel closes the dialog without doing anything. If the task has moved on to another attempt, nothing is done. If the state changed while the dialog was open, it reads the facts again and you can confirm again.

Other cards explain why there are no buttons. A request or plan card says work actions are on its tasks, and a task in a project not shared with you offers none. A configured agent or machine card says it has no work action, names the places where the agent for a job is set (the Status page cards Jobs and their model lists and Fleet and qualification, and for administrators the Fleet card on the Admin page) and links to Jobs and their model lists on the Status page and to Fleet and qualification on the Status page. Those links also appear, with the agents' names, on an unfinished task or its attempts when an agent it depends on is not available. When a task, attempt or set of work card has nothing to offer, the panel says your access does not allow an action here, or the work has ended or moved on.

## Read the colors and icons

Every state has words and a mark as well as a color, so nothing depends on color alone. The key is under the map, titled Color and Icon Mapping; select it to open it. For example, a blue node with a moving dashed ring is running, a violet thick outline with an exclamation mark is Blocked (it cannot go on by itself and needs a person's help; the cause is shown), an orange exclamation mark is Needs a person (it is waiting for your decision or approval), a red outline is Stopped (a person stopped it) or being stopped, and a white triangle is an attempt, one execution of a task.

## Color and Icon Mapping

The key lists every state with its mark, name and meaning. Besides the examples above, it covers Running, No activity, Hold requested, Held, Stop requested, Unable to confirm the stop, Review required, Approved, not published, Waiting, Done, Failed, Idle, In use, Not available, Disconnected and Not recognized. It also explains the labels a card can carry for a corrected plan (Review, Replanning and Plan expired). The Controller card's states are not in the list.

Pointing at a card, or moving keyboard focus to it, shows a short summary. For No activity, Blocked, Stopped and Needs a person, the summary also says what the state means.

A stopped task says it was stopped by the controller only when nothing on record shows that someone asked for the stop. If a request to cancel or a stated intent is on record, the map says who stopped it, or says the person is not recorded. A device that happens to be named `controller` is therefore never shown as the system.

## Act from the map

A node's menu and details panel act on the work itself. Each action's name ends in an ellipsis (Hold…) because it opens a confirmation first, and it is refused if the work has moved on since you looked. The buttons are listed under [Actions](#actions). Moving nodes changes nothing about the work.

## What this line stands for

When more than three connections join the same two cards, the map draws one line with a number on it. The number counts those connections; when all of them are reviews, they are the recorded reviews of one task. Selecting the number opens this panel below the map, with one row for each connection: the task's name, then the two cards and how they are connected. A task reviewed four or more times, for example, gets one row per review. A row has an Open link when there is a page for the task. Close or Escape puts the panel away.

## The map as a list

List view puts two tables where the drawing was, and the button changes to Map view to take you back. The tables follow your Show and Project choices and whether disconnected agents are shown, and a line above them gives the disconnected count. The list has its own copy of the key, closed until you select it. With nothing to show, both tables are empty.

## Nodes

One row for each card shown, with Kind, Name, State and Link. Configured agents come first, followed by requests and sets of work, plans, tasks, attempts and machines. State gives the controller's words, the state's name in brackets and any recorded cause, or No state recorded. Link says Open when there is a page for that task's work, and None otherwise. The Controller card has no row.

## Connections

One row for each connection between two cards that are shown, with From, Kind, To and Link. Kind reads made the plan, has the task, waits for, wrote, has the attempt, runs on, uses or reviewed, and each row reads from From to To. A wrote or reviewed row starts at the agent that planned or reviewed. Lines that the drawing groups together get their own rows here. Link says Open when there is a page for the task, and None when there is none or when either end is a task in a project not shared with you.

## Columns

The map reads from left to right in six columns: configured agents (the job connections and the Fleet's worker capabilities), requests and sets of work, plans, tasks, attempts, and machines. A machine that is not approved shows in words, for example "A machine whose approval was withdrawn".

## Why a task stopped

A blocked, stopped or failed task says why, in the controller's words, such as "A temporary problem" or "An assigned capability is unavailable". When the records do not say, the card reads "Blocked: reason unknown" and the map does not guess. For an unavailable capability, the card also names the skill or connection that could not be provided.

A running step with no sign of work for more than 10 minutes shows No activity. The words say how long, and tell you to open the task and choose Cancel. If Cancel is refused because the run has ended, an administrator can choose Declare the run ended.

After you cancel a task, the card first says Stop requested. It becomes Stopped only when the controller has proof that the work ended. If that proof is late (120 seconds unless an administrator sets another time), the card reads "Unable to confirm the stop: the worker has not been proven stopped". Nothing is lost while you wait, and the partial work is kept. An administrator can change the wait with `forgecommand settings set work.stop_unconfirmed_after_seconds 300` (30 to 3,600 seconds), and can declare a remote machine lost with `forgecommand machine abandon`, which releases its held capacity and hands its work to a person.

A stopped card says who stopped it: "Stopped by a person", "Stopped by an automation principal", "Stopped by the controller", "Stopped: replaced by a corrected plan", or "Stopped (who is not recorded)". The name is shown only to a reader who may see everyone. Stopping a task does not stop the tasks that wait on it.

A corrected plan that waits for you shows "Review required: a corrected plan is waiting for confirmation". Open the request from the card's panel, read the plan, and confirm or discard it. Nothing starts until you confirm. A plan lasts 30 minutes. After that the card says Plan expired and you ask again with Respond. While the label says Replanning, the plan is still being prepared.

## Who sees what

A task in a project that is not shared with you is a plain square labeled "a task in a project not shared with you", with its state in words. It has no name, link or actions, and you cannot move it. Your saved layout is yours alone.

## Saved layouts

The page saves your arrangement about two seconds after you stop moving a node and says "Layout saved." The arrow keys move the selected node 16 pixels, or 64 with Shift. A layout saved before the cards were wider may overlap. The page then moves the cards apart on screen without saving, and says "Some cards overlapped, so they were moved apart on this page. Select Reset layout to return to the automatic arrangement." If you change the layout in two windows, the second save is refused with "Your layout changed in another window; reload to see it."

## Limits

A direction for Steer can be up to 20,000 characters. The directions for Respond can be up to 1,000 characters. A reason for Hold is optional, up to 500 characters. The Since date goes back at most 89 days.

## From the command line

Every action has a command that sends the same request. `--attempt` is refused, and nothing is done, if that attempt is no longer the task's current one.

- Steer: `forgecommand requests direction REQUEST_ID --text "Keep the change small."`, with `--attempt` if you want.
- Hold: `forgecommand task hold TASK_ID`, with `--interrupt` to stop the running step now.
- Release hold: `forgecommand task release-hold TASK_ID`.
- Release plan: `forgecommand plan release-hold PLAN_ID --reason "why"`. It prints the held tasks and the command to confirm.
- Cancel the task: `forgecommand task cancel TASK_ID --reason "why"`.
- Respond: `forgecommand task retry-with-directions TASK_ID --directions "Keep the change small."`.
- Stop the whole set: `forgecommand changeset stop SET_ID --reason "why"`. A terminal shows the steps first. `--plan` prints them with a digest, and `--confirm DIGEST --reason "why"` stops exactly those steps.

## When the work has moved on

If you see "This changed while you were looking.", the task changed between the dialog reading it and your confirmation. Nothing was done. Read the facts again and confirm if it is still what you want. "This command was for attempt … but the task has moved on to …" means the attempt you chose is no longer the current one. Close the dialog and look at the task again. "Your sign-in ended. Sign in again…" means the controller no longer accepts your sign-in. Sign in again.

## What the map never does

The map never retargets work silently. When an agent the work depends on is not available, the Details panel says "An agent this work depends on is not available" and names it. Nothing is reassigned, and the map offers no reassignment action. Set agents on the Status page (Jobs and their model lists, Fleet and qualification), then use Respond.

The map never pauses a running agent. Hold stops new steps from starting, and the step that is running either finishes or, if you choose, is interrupted.

The map never invents a cause or a person. A task with no recorded cause is "Blocked: reason unknown", an unproven stop reads "Unable to confirm the stop", never "Stopped", and a stop with no recorded author is "Stopped (who is not recorded)".

The map never approves, publishes or starts anything by itself, and it never believes a worker's own word. A worker that says it is done changes nothing on the map. Only what the controller recorded does.

## If something looks wrong

- "Sign in to see the map." You are not signed in, or your sign-in ended. Sign in again.
- "The map is not available to these credentials." The token lacks the `read` scope. Ask an administrator.
- "The map did not refresh; showing the last one received." The controller did not answer. The page retries, more slowly each time, up to a minute. Select Refresh to try at once.
- "Some work is not shown…" More work exists than the map holds. Choose a project or a shorter period.
- "That project is not known to you." You may not read that project, or it does not exist.
- "Please write the direction." Steer needs your words.
- A square with no name is a task in a project not shared with you. Ask the project's owner for access.
