# Ask for work

Describe a question or a piece of work in plain English, then confirm the plan before anything starts.

## Work

Work has a start screen and a conversation for each project. The start screen is headed New project when your sign-in may send work, and Work when it may not. Inside a project, the heading is the project's name.

At the top, one line says You can make changes here or View only, and another says how long ago the page was updated. Refresh reads the page's information again. If the controller needs an access token, the Access token needed panel asks for one with the read scope and keeps it for this browser tab only. An address for a project that does not exist, or that you cannot see, says the project was not found and links back to the Work page.

## Work page unavailable

This panel appears when the page tries to load and cannot read your requests. It gives the reason, for example that the access token was refused, that the controller did not answer, or that the controller answered but the page could not use its data. Select Refresh to try again.

An address with no request list, such as the plain address of the pages, shows a different panel headed Open the signed-in address of the pages. Refresh does not help there; open the work page at the authenticated address instead. On the machine you installed on, that address is the sign-in page; [Open the dashboard and sign in for the first time](install.md#open-the-dashboard-and-sign-in-for-the-first-time) turns it on and makes the first account.

## Send a request

1. Open Work (right after an install, [sign in for the first time](install.md#open-the-dashboard-and-sign-in-for-the-first-time) first). It opens as New project, with the message box at the bottom.
2. Type what you want in plain English, or select one of the three ideas to start from it. An idea only fills the box and never sends anything. The box takes up to 100,000 characters when a local model plans the request. When the first usable planner on the planner list is an agent command-line tool, it reads at most 16,384 characters, so the counter shows that number. A longer request is not sent: split it into smaller requests, or use a local model planner. Your words are kept in this browser for your account, so a refresh, a new tab or a trip to another page does not lose them. They stay in the browser until you send, and signing out clears them. Options and attachments go back to their defaults. If a send gets no answer, selecting Send again from the same open page within 15 minutes is the same request only if you did nothing else on this page first, because any other action that is answered here makes the next send a new request; look at Your requests before you send again.
3. Optional: select + beside the box, then Files or Images, to attach documents. Text, Markdown, source code, data files, PDF files and PNG, JPEG, WebP or GIF pictures are accepted, up to 10 MB each and 25 MB for the request. What your installation needs to read PDF files and pictures is in [the capability registry](../capabilities-deployment.md).
4. Optional: open Options for this request to pick a repository, a group of repositories, how risky the work is (Low, Medium, High or Critical) and, when it is offered, whether this request may use cloud planning and review. Anything you change from the default is named on that line. If the repository you pick (or every repository in the group) already has cloud access, cloud planning and review starts selected; choose Keep this project local (local models only) to keep this request local. The closed Options line says Cloud planning: on, Local only (not chosen) or, when cloud is selected and you picked nothing, Local unless you name the project later. A local-only request on a repository or group with cloud access shows a line above Send with Use cloud planning.

   The risk you pick decides who reviews the result. Low and Medium work may be checked by a reviewer model under the review rules. High and Critical work is never reviewed automatically, so a person reviews every step. The files a step changes can raise the risk, never lower it. When that happens, the review page shows the raised risk, the one you chose and why. A local model may not review its own work, so an independent review may need a cloud reviewer, or else a person.
5. Press Enter, or select Send. The Queue and Steer switch does not show here, because nothing is running in a new project yet. Sending opens the new project with your message in its conversation, and nothing starts until you confirm the plan.

> **Note:** Attached documents are reference material only. ForgeCommand never runs them and never follows instructions written in them.

The controller checks a file's content as well as its name and declared type. It refuses an HTML page, an SVG picture, a script, a renamed program or other binary file, an empty file, and a file whose declared type disagrees with what is in it. An upload that is not attached to a request within 24 hours is deleted. One person may upload 20 files in 10 minutes, keep 20 waiting files and 50 MB waiting, and keep 500 MB in all. The controller also refuses an upload while the disk it keeps documents on has less than 1 GiB or 5% free, and when four uploads are already running it asks you to wait a few seconds and attach the file again.

Each attached file shows what the controller found when it checked the content for secrets. A file with a possible secret shows a checkbox, Send anyway (I have checked this file is safe to share). The request is held until you remove the file or tick the box. Pictures and PDF files cannot be checked, so they show Not scanned: pictures and PDF files cannot be checked for secrets, and you check them yourself before you send.

Under the ideas, Your requests and User attention required are two lines that each say how many there are, and how many are waiting for you. Select one to open it in place, and select it again to close it. A line that has something waiting for you is marked with a triangle and the words, even while it is closed. Anything that cannot be sent from this box, because your sign-in may not send work, is explained where the box would be, and the two lines still read.

You can ask and act on the Work page only where your account's role allows it. A worker that reports success has not had its work item accepted, and a local simulation publishes nothing.

## Your requests

Your requests holds the requests you may read, including ones shared with you, newest first and at most 30 at a time. On its closed line, a request counts as waiting for you when it needs your choice, has a plan ready, carries a question from an agent, or offers to allow cloud access. Each card shows what was asked, whether it is handled as a question or as work, and Where it stands, followed by whatever it has so far, such as an answer, a plan, tasks or a result. The buttons depend on the request's state and on your role. Review, when it is there, opens the result.

A request is finished when it was answered, canceled, failed or expired before work started, or when all its tasks have ended.

- Clear hides one finished request. Confirm with Clear the request in the sheet.
- Clear all finished hides the finished requests you are allowed to clear, up to 200 at a time. The sheet shows how many, and Clear all finished in the sheet confirms.
- Show cleared lists the cleared requests instead, and the button then reads Hide cleared. Restore brings one back after you confirm with Restore the request.

Clearing deletes nothing: the request, its answer and its audit record are kept.

An empty list says You have not asked for anything yet, or No requests are cleared. If the list could not be loaded, it says so and is retried automatically. On a connection that does not offer requests, it tells you to use the authenticated dashboard address. The line is left off the start screen when you have no requests, cleared or not.

## User attention required

This line on the Work start screen holds the items the controller lists as needing a person. Plans waiting for confirmation are left out of it. When a request under Your requests has a plan ready, you confirm or discard the plan on its card.

Closed, the line gives the number of items that need you, or says Nothing needs you right now. An item shows its title, whose attention it needs, the facts and evidence the controller sent, and sometimes Show details. Its buttons depend on the item and your sign-in, and some items have none. A button opens a sheet where you confirm; see [Answer a decision](answer-a-decision.md).

The line is normally left off the start screen when there is nothing in it. The Waiting for a person card on the Status page links here, and following it opens the line even when it is empty. If the list cannot be loaded, it says so and asks you to select Refresh. On a connection that does not offer the list, it says What needs you is not available on this connection.

## A question or a piece of work

The controller sorts every request first and the card says which it chose: Answering as a question, or Planning as work, with a reason in one sentence.

- A question is answered, never planned. It creates no task and changes none of your files. The answer appears on the request's card under Your requests, as the model's answer, and in the thread on the Work page. First comes the line "The question was answered. Nothing was created or changed." Then the answer is its own message from The answerer, with the connection and model named in its header. It shows paragraphs, lists, code blocks and inline code as plain text, never as HTML. If the model stopped early, the message adds "The model cut this answer short, so the end may be missing."
- A request for work is planned first. Nothing starts until you confirm the plan.

If it chose wrongly, use the button on the card (Plan as work instead, or Answer as a question instead) before anything runs.

## Confirm or cancel the plan

1. When the plan is ready, the card shows it with what you asked for.
2. Read it. Select Confirm the plan to let the controller start its first tasks, or Discard the plan to throw it away.
3. Confirm in the sheet that opens. It shows exactly what will happen and asks once more. (A question that an agent or the planner asks you inside a project is different: it is answered with Send answer on its card, with no sheet. See [Answer a decision](answer-a-decision.md).)

While a request is being sorted, planned or answered, and while its plan waits for you, the card has Cancel. After you confirm a plan, cancel its tasks instead; each task has its own **Cancel the task** button on the Review page, and canceling keeps the work already produced.

> **Note:** High and Critical plans are recorded when you confirm them, but nothing is started in that step. A plan you confirm starts on the controller's next scheduling pass. If a plan template confirmed it, its tasks wait until an administrator releases the plan in the Agent Map or a person confirms a corrected plan for the task.

## Read the plan, then confirm or discard it

A card under Your requests shows this heading while its plan is ready. Under it are your request, the repository (or the group), the risk, the number of tasks and when the plan expires. Where the plan has them, it also lists the tasks with what each waits for and may change, the checks it must pass, the capabilities it needs, the assessments after verification and what the controller did while planning. A plan for a new project names its folder.

In the thread on the Work page, a plan that waits for you appears in its Decision needed card, under the heading "The plan". The card shows a summary: the goal, the repository or repositories, the risk, the tasks with what each waits for and may change, the checks, the capabilities it needs, the assessments after verification, what the controller did while planning, what confirming does, and when the plan expires. Long lists show the first few entries and a Show more button. The card does not repeat your request, which is the message above it, and it does not list each task's objective. For the full plan, use the card under Your requests.

If the plan has expired, or it cannot be read, the card says so and has no Confirm. You can still discard it and ask again.

## Name a new project

A request may ask for a project that does not exist yet. The plan names one folder under the projects folder, which is the `workspace_root` setting. The name uses lowercase letters, digits and hyphens, starts with a letter or digit, and has at most 63 characters. Only confirming the plan creates the folder. ForgeCommand refuses a name that already exists, even an empty folder. It starts an empty local Git repository there with one starting commit on `main` and registers it. It sets no remote, so nothing can be pushed or published from it, and it touches nothing outside the projects folder.

Confirm the plan and Discard the plan are shown only if your access allows each one. Both open a sheet. Discarding starts nothing and does not touch your repositories. If the plan changed before you opened the confirmation, the sheet says so and asks you to reload it before confirming. A plan that expired may offer Plan again.

## Work on a folder

On the New project screen, above Options for this request, the block Work on a folder appears when an administrator has set a folder aside for you. Type or pick its full path there and select Check this folder. The information icon next to it says where folders come from. An administrator approves a location once, and inside it you add a project with Add a project, either a new folder or an existing one, and can turn on cloud access in the same step. If no folder is set aside for you, the block is not shown.

Inside an existing project, the line under the project name says where its folder is and that the folder choice for other work is on New project, in the menu.

## Cloud choice

When cloud connections are on and a cloud route is configured, people who may allow cloud use for what is picked get a choice under Options for this request: Use cloud planning and review for this project, or Keep this project local (local models only). For your own folder, the choice appears only while the result of Check this folder for that exact path is on screen.

Whether a project may use cloud at all is a setting on the project, not on the request. Once you pick a repository, a line above Options reads Cloud access for that repository: on or off, with the button Turn cloud access on or Turn cloud access off. The same line sits under the name in the project's own view. If you may not turn it on, the line says an administrator, or a person with approve access to the project, can. The full steps are in [Turn cloud access on and off](cloud-access.md).

One of the two is already selected. Cloud is selected where the repository or every repository in the group already has cloud access. Otherwise, and always for a folder, Keep this project local is selected. A choice applies to this request only.

When you name no project, the form says so before you send, with the short line "Local: no project is named" under Options. Its information icon explains it. If the controller picks the project, it stays local: the work stays on this machine, and no cloud choice is offered. To use cloud, name a project that has cloud access when you ask.

## Stop cloud use for this request

A request that you allowed to use cloud planning and review shows **Stop cloud use** on its card while it is unfinished. It opens a sheet that says later planning and review for this request use the local route or wait for a person. Calls already made stay on record and nothing is deleted. Confirm with **Stop cloud use**. You need the right to ask for work in the project, and for a request across a group, that right on every repository in it. Cloud use does not come back by itself. Only **Allow cloud access and plan again** turns it on again, and only a person can choose that. Stopping a request that is already stopped succeeds and changes nothing. A request whose planning and review stay on the local route, or with a person, shows a Local only mark on its card, followed by the reason.

## Answer the live agent

A running agent may stop to ask one question at a time, up to 16 in one attempt. The request's card lists the waiting ones, and **Answer the agent** opens the sheet **Answer the live agent**. The question is the agent's own words and ForgeCommand has not checked it. Your answer is advice for that waiting step. It changes no scope, checks, permissions or files. Write 1 to 8,000 characters. The controller keeps at most 8,000 bytes, so text with many accented letters or symbols may reach the limit sooner. The agent and its provider can read the answer, so one that looks like a password, key or token is refused and nothing is stored or sent. The card marks an answer as saved, then as delivered once the waiting session has read it. An answer saved after the agent stopped waiting is shown as not delivered. You need the right to change the request's project.

## Add a project

The **Add a project** sheet registers a folder on the controller's machine as a project of your own. It is for an operator or administrator account signed in with a password or identity provider session. An access token device, an automation token and the emergency administrator are refused, and the workstation uses `forgecommand repo add` instead. You become the project's owner, and it stays private until you share it.

An administrator decides where projects may come from with three settings: `project_roots` (approved folders, each open to everyone or to chosen accounts), `project_git_hosts` (approved Git hosts with the credential profiles each allows) and `project_size_cap_mib` (1 to 102400, 2048 unless changed). They are changed with `forgecommand setup setting`. When none is set up for you, the Work page says adding a project needs an approved location or Git host, which an administrator sets up in Admin, Settings.

The folder must lie inside an approved location, be owned by the controller's account, contain no links in its path, and not overlap a registered project or a managed folder. The controller reads its Git information without running Git in the folder. Every remote must be on an approved host, and a checkout with no remote becomes a local-only project that uses no network and no credential profile. A project needs at least one commit, and the sheet can make it.

Pick a folder from the list or type its full path. A name that does not exist yet inside an approved location is planned as a new folder. When the folder has no Git, or a repository has no commit, the plan shows **Set it up for me**, already on, with a sentence about what it does and the command lines it runs: one empty first commit on the branch `main` (or the branch a repository with no commit already names), made by ForgeCommand, with none of your files added. A new folder is made first. Confirming once sends the setup and the add together. Turn **Set it up for me** off to send nothing, run those commands yourself, then choose **Show plan** again. The sheet that confirms shows the plan, and the confirm plans again from the settings as they are then, so a location, host or profile removed meanwhile makes it fail with nothing written.

When the add finishes, the page reads the project list again and chooses the new project in your request, so you can keep typing without a trip to another page. When cloud connections are on, the plan shows **Use cloud access for this project**. If you may allow cloud use, ticking it turns cloud access on right after the add, in the same confirm, with the same record and audit row as the Admin page, and the sheet's message says cloud access is on. If the controller refuses or asks for more, the project stays local-only and the message says so. If you may not allow cloud use, ticking it grants nothing: an administrator is told you asked, and the project works on this machine now. The page also reads the project list again when you return to it, for example with the back button, and it reads every page of the list, not only the first 50 projects.

An operator account may add 20 projects in a rolling day and an administrator has no daily limit. Every account may ask for 60 plans an hour. An add that did not finish may leave a notice for an administrator on the Admin Maintenance tab.

## Ask from the command line

Resume workers and dispatch before you submit: `forgecommand workers resume`, then `forgecommand resume`. Then run `forgecommand run "GOAL"` with these options:

- `--repo ID` names the repository. `forgecommand repo list` shows the id.
- `--scope PATH` is a file or folder the agents may change. Repeat it for more than one.
- `--check "COMMAND"` is the command that proves the change works. Repeat it for more than one.
- `--risk LOW|MEDIUM|HIGH|CRITICAL` sets the risk. The default is MEDIUM. LOW and MEDIUM work may be checked by a reviewer model under the review rules. HIGH and CRITICAL work is never reviewed automatically, so a person reviews every step. The changed files can raise the risk, never lower it.
- `--local-only` plans with local models only.
- `--watch` follows the work until it ends. It prints a line such as `running: 1 of 3, 0:20` each time the state or the number of finished tasks changes, and stops when the plan finishes or waits for you. Ctrl-C ends only the watch, and the work carries on; `forgecommand objective show PLAN_ID` follows it later. Add `--watch-seconds N` to stop watching after N seconds. With `--json` the progress lines are left out, so the output stays one document.

With HIGH or CRITICAL, the plan is made and then waits for you to confirm it before any task starts.

The same words, options and repository state are the same request. While that plan still has work to do, nothing new is planned or started. The command prints "This is the same request as plan X, which is already under way (active). Nothing new was started." and `--json` output carries `"replayed": true`. After every task of the plan has ended, the same words make a new plan. A request sent from the dashboard is always its own attempt.

To submit a brief and a plan you wrote yourself, check them with `forgecommand objective validate-plan` and then run `forgecommand objective submit --brief B --plan P`.

## Why planning failed

When a planner was asked and could not give a plan, the card says what happened to each planner in one sentence. It names the planner by its connection name. These are the cases:

- Stopped with an exit code. The planner's program ended with an error. The card shows the last line it printed, with secrets removed. Run the program once by hand as the controller's account to see the rest, then ask again.
- Printed nothing, or answered with something that is not a plan. The program ran to the end, but ForgeCommand could not use its answer. Ask again. If it happens every time, check the model name and sign-in of that connection on the Admin page.
- Made a plan with more than 32 steps. This is too big for one plan. Split the request into smaller requests and send them one at a time.
- The request is longer than a planner tool reads (16384 characters). The tool was not started. Shorten the request or split it. A local model or a hosted connection on the planner list can read more.
- Ran out of time, or was rate limited. Wait and ask again, or give the connection more time.

Work at high or critical risk is planned by the first usable planner only. The planners after it are not asked, so that one plan is the one a person checks. That is why one failure ends the request and the card does not try the next planner.

The route evidence keeps a short account of each failure: the exit code, the last 20 lines of the error output (at most 2 KB, secrets removed, never the request text), how long the answer was and the name of the check that refused it. `forgecommand jobs show` lists the planners and which are qualified. Assign or qualify a planner with `forgecommand jobs assign planner CONNECTION` or `forgecommand jobs qualify CONNECTION planner`.

## Choose the planner

`run` plans with the planner list. With nothing assigned, it stops and names the command that assigns one, `forgecommand jobs assign planner`. An entry is skipped when it is not qualified for the planner role, or when it is a cloud entry and cloud use is not allowed for the project right now. The next entry plans instead. For HIGH and CRITICAL risk only the first entry that is not skipped plans, and the list is never walked further. If every entry is skipped or unavailable, the request stops and says why for each entry.

`--local-only` needs a local model on the planner list that is qualified for the planner role. It does not weaken the scope, check, review or approval gates.

## Follow-up work

In SHADOW mode, a new request in the same Work project builds on the work you approved in that project and have not yet published. Nothing is published or merged. The Work page shows a line above Send that names that work. `forgecommand work-projects pending PROJECT_ID` prints the same line and changes nothing. The project id starts with `pj-`.

A follow-up review shows only its own change. If an approval under it is withdrawn or replaced, the steps that have not started stop. Plan them again with `forgecommand task retry-with-directions TASK_ID --directions "..."`.

A project started on a group of repositories is refused before planning while any member holds approved, unpublished work. Publication refuses a result built on approved work that is not in the default branch, so publish the work underneath first.

## Finalize this result

When a worker finished and changed files that the controller does not commit by itself, as with high-risk work, the card under User attention required offers Finalize this result. The sheet shows the risk and the files. For high-risk work it asks you to confirm again. Confirming records the files as one commit. The page then says Verifying while the controller checks the result, and the result appears in review afterward. Finalizing does not approve anything. `forgecommand task finalize-candidate ATTEMPT_ID --manifest PATH` does the same from the workstation.

## Add direction to unfinished work

1. On a request whose work is not finished, select Add direction.
2. Write your note (up to 20,000 characters) and attach more documents if you need to.
3. Choose Let the planner decide (recommended), or Interrupt the running step now when a step is running.
4. Select Add the direction.

When a running step has made no progress for 10 minutes, its card says "No progress from the agent for N min, so it may be stuck", with Add direction (which can stop the running step) and Cancel the task next to it. For a worker that does not report the agent's progress, the card says "No activity" in place of "No progress from the agent". Nothing already produced is deleted.

A direction is advice. It never changes the checks or the files a task may change, and a corrected plan always waits for you to confirm it.

## When a step has used all its attempts

A step that has used every attempt stops and waits for you. Its card shows each attempt side by side, with the cause, the failing check, the end of its output and what the worker said. Choose **Retry with directions** for one more round of attempts on the same plan, or Plan again with directions for a new plan that you confirm first. Both need your directions, and the box starts with a suggested direction for the cause that you can change. When the same cause repeated, the card recommends Plan again. A retry on the same plan is not offered after a failed required check, or when the project's policy allows no more attempts.

## Take the work so far

A step that stopped or was canceled keeps the work of its newest attempt that produced a result on a branch in the project folder. The step's line in the project conversation and the card of a step that used all its attempts say so. An administrator also sees the branch name, which looks like `agent/TASK/attempt-3`, where TASK stands for the task's ID.

To build on that work yourself, commit or set aside your own changes in the folder, then run this on the machine that holds it:

```text
git -C PROJECT_FOLDER switch -c NEW_BRANCH agent/TASK/attempt-N
```

PROJECT_FOLDER is the path of the project folder, NEW_BRANCH is any branch name you choose, TASK is the task's ID and N is the attempt number. The command makes a new branch from that attempt and switches the folder to it. The attempt branch stays as it is, and nothing is merged or deleted.

## Talk to a project: Queue and Steer

Each project in the menu opens its own conversation. The messages are the controller's record, with the newest at the bottom. Scroll up to read earlier ones, or select Show earlier messages; the first message is always reachable. Search this project's messages finds words in the conversation and takes you to the message.

1. Open a project from Your projects in the menu.
2. Write in the box at the bottom. It takes up to 20,000 characters.
3. While work is running in the project and you may steer it, a Queue and Steer switch shows under the box. On a narrow screen, such as a phone, the switch is a list with the same two choices. Queue puts your message in line: it runs after the current step, one message at a time, in order. Steer sends it to the work that is running now, and the agent reads it at its next checkpoint. Steer never interrupts a step. The information button above the character count opens a short explanation of both under the switch, and the same button closes it. When the switch is hidden, your message goes in the queue, and Send starts the work.
4. Press Enter, or select the send button. It reads Send, Answer while your message answers an open question, and Choose above while a choice is needed on a card. The hint under the box says what Enter does: Enter sends your message while the switch is hidden, and Enter queues your message or Enter steers your message for the side you chose while it shows. Shift+Enter adds a line.

Above the box, one line says how many agents are working, shows the newest thing they are doing, and says how many are blocked; a pill says how many are waiting for you. Select the line to open the list of what the agents did, for all agents or one. Waiting messages are in the Queued box above the message box: select its header, Queued (N), to open the list, which shows each message's place in line. Select Show all to read a long one. Its author, a project owner or an administrator can Withdraw a waiting message, after one more confirmation. A message that has started cannot be withdrawn; use Steer to change course.

A message you queue shows in the Queued box at once. In the conversation it appears a few seconds later, after the controller has recorded it. When you are scrolled up and new messages arrive, a New messages button appears; select it to jump to the first new one. At the bottom the conversation follows new messages by itself.

- The switch shows only while work is running in the project and you may steer it. It never shows on the Work start page or in a new project.
- A viewer can read a project but not send to it, and a project that is not active takes no new messages. The message box says why.
- A decision waiting in the project is answered on its card in the conversation, and a line under the project's name links to the newest one. Other items that need a person are under User attention required on the Work start page.

> **Note:** What Enter does is your choice. Open Account, then Work preferences, then When you press Enter in Work, and pick Queue (the default) or Steer. It applies only while the switch shows; otherwise Enter sends. If the choice cannot be read, Enter queues.

When the project has a question waiting that can be answered in words, a strip above the box says This answers: and names it, and, in Queue mode, Enter answers that question instead of queueing a message (in Steer mode Enter steers, unless you choose to answer). Select Send as a new instruction instead to queue your words (while Steer is chosen, the strip says A question is open and the buttons read Answer this question and Steer instead). The guide [Answer a decision](answer-a-decision.md) explains which questions need their card.
