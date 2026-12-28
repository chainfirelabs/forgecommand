# ForgeCommand UX contract v1.0

Status: the product contract for the user-facing ForgeCommand, brought up to the
shipped 1.0.0 interface. The internal control plane remains ForgeCommand. The release
implements the plain-English run command, the interactive setup wizard
(`forgecommand setup wizard`), the dashboard with its signed-in actions (the action sheets
below), terminal status, and desktop notifications. A model change is rolled back by a person's
command (`forgecommand model rollback`), not automatically; automatic rollback is not part of
this release.

## Product promise

ForgeCommand helps a person give local Artificial Intelligence (AI) agents useful software work, understand what
will happen, and keep control of every consequential action. Data stays local by
default. ForgeCommand never claims that it published, merged, deployed, or changed a
remote system unless an independently verified external receipt says so.

Linux and systemd are the first supported profile, but the User Experience (UX) must keep platform
and service-provider boundaries adaptable. The guided path is `forgecommand setup` and
should take less than 15 minutes on a prepared machine, excluding model
downloads, compilation, and hardware provisioning.

Ordinary work starts with:

```text
forgecommand run "PROMPT"
```

Technical terms used in advanced views are expanded on first use: Secure Hash
Algorithm (SHA) commit identifier, Local Area Network (LAN), Hypertext Transfer
Protocol (HTTP), Transport Layer Security (TLS), Virtual Private Network (VPN),
Command-Line Interface (CLI), and Application Programming Interface (API).

The user should not need to know scope, checks, risk classes, model names, or
internal plan formats to begin. ForgeCommand infers safe bounds, shows them before
dispatch when material, and asks a short clarification only when necessary.

## Vocabulary

Use these terms in ordinary screens and messages:

| User term | Meaning |
| --- | --- |
| AI model | A model that supplies planning, coding, or review capability. |
| Agent | A bounded worker carrying out one work item. |
| Work item | One requested piece of work and its status. |
| Fast Agent | Routine, quick local work. |
| Coding Agent | Complex implementation and refactoring. |
| Deep Advisor | Planning, explanation, and difficult diagnosis. |
| Independent Reviewer | Separate review of the proposed change. |

Friendly labels are presentation labels defined by the active profile; they are
not model roles and no label grants authority. Profiles may map “Fast Agent,”
“Coding Agent,” and “Deep Advisor” differently, but the ordered capability tiers
are always `basic < standard < advanced`. Actual provider, model, endpoint, context,
qualification, exact identity, and agent command-line tool product name
are available through an “advanced details” disclosure. Do not expose
`TaskBrief`, `PlanSpec`, lease, claim, or other controller terms in ordinary
flows.

## Golden paths

### First setup

`forgecommand setup` is a guided wizard:

1. Welcome and plain-language safety promise.
2. Confirm the selected platform/service profile and show the estimated time.
3. Detect existing Herdr, model servers, service units, model files, and
   configuration. Offer import, repair, or a clean setup; never overwrite
   silently.
4. Select one or more explicit repository roots from a file chooser or typed
   absolute path. ForgeCommand must not scan the LAN or discover arbitrary folders.
5. Import the approved endpoint file, or choose a local file. Show every
   configured endpoint as `UNKNOWN`/`UNQUALIFIED` until the later explicit
   qualification phase. A valid manifest may be imported as `UNQUALIFIED` or
   `UNAVAILABLE`; lack of qualification alone is not a reason to reject it.
   Malformed, ambiguous, or unsafe manifests are rejected.
6. Show the hardware, disk, service, and configuration inputs that qualification
   will later inspect. Do not probe them in this inspect slice. Run the separate
   bounded qualification after an identity, configuration, or hardware change.
7. Show the normal service profile and ask for separate confirmation before
   activation or any service restart.
8. Finish with a copyable `forgecommand run "PROMPT"` example and a link to the
   dashboard.

The wizard must report progress, preserve existing installations, and show an
undo/rollback path before changing a service. Setup offers a dry-run/preview
that performs inspection only. Applying a preview requires a digest-bound
confirmation: the selected files, expected repository SHA, service profile,
and endpoint manifest digest must still match. A changed ref or digest expires
the preview and requires a new inspection.

The prepared-machine setup target is under 15 minutes for installation and
configuration only. The later quick qualification has its own bounded timeout
and progress target; model downloads, builds, and hardware provisioning are
outside both interactive targets. User configuration is stored under
`$XDG_CONFIG_HOME/herdr`, falling back to `~/.config/herdr` when the variable
is unset.

The ordinary one-repository case may use the current directory as an implicit
environment when it is already registered and uniquely identifies one project.
ForgeCommand must show which repository was selected. Multiple matches, an unregistered
directory, or a cross-repository request requires explicit repository selection.

The product flow is always **inspect → plan → apply**. The first inspect slice
is provably non-mutating and reads only the selected filesystem/configuration and
Git metadata. It makes no network request and does not call health endpoints,
model APIs, a service manager, the controller, or a database. It cannot write a
service unit, model file, worktree, branch, repository ref, or controller state.
Plan produces a preview and digest. A later, explicitly named qualification
phase may call `/health`, `/v1/models`, model identity probes, and bounded
benchmarks; those results do not belong to the inspect result.
Apply is the only phase allowed to create work or change an approved service,
and it must recheck the digest and expected SHA immediately before acting.

### Prompt to work item

The prompt screen has one large plain-language field and an optional repository
picker. After submit, ForgeCommand shows a concise impact preview:

- repositories and files likely to be touched;
- proposed work items and friendly agent roles;
- selected normal or local-only model profile;
- checks ForgeCommand will run;
- whether work can start automatically or needs approval.

For multi-repository work, the preview is editable. The user must confirm the
repository set and any material scope change before dispatch. A normal prompt
may start without explicit scope/check/risk fields; advanced controls remain
available behind “Adjust boundaries.”

### Plan, edit, and dispatch

The plan screen uses “What will happen,” “Files,” “Checks,” and “Agents.” It
offers Edit, Ask a question, Confirm, and Cancel. A model override accepts only
a stable capability or profile ID, never a free-form model name or URL. The
controller fully revalidates that ID for task, role, risk, identity, tools,
context, and current qualification at dispatch. A change to identity,
configuration, or relevant hardware triggers a quick qualification before that
model can be used.

Activation, service restart, profile swap, and any action that broadens access
always require an extra confirmation explaining the consequence. Ordinary local
work can proceed through the existing controller safety gates without repeated
technical prompts.

### Progress and completion

The dashboard and CLI show the same status and timestamps: Preparing, Waiting,
Working, Checking, Needs your answer, Blocked, Failed, Ready for your review,
Ready for manual publication, and Complete locally. Progress is factual; never
invent a percentage when no measurement exists.

Workstation v1 provides a loopback, read-only dashboard (the authenticated dashboard adds the request and action controls described below). The illustrative
`https://controller.example.test` address is a configurable deployment
example served by a separate Transport Layer Security (TLS) authenticated reverse proxy on a private
network or WireGuard interface; ForgeCommand itself remains loopback-only.
Private Local Area Network (LAN) Hypertext Transfer Protocol (HTTP) must warn that prompts and evidence leave the host and require
an explicit data-boundary acknowledgment. An optional Platform trusted-access
profile may expose approval and cancel buttons through authenticated Virtual Private Network (VPN) access,
but those actions become controller intents. A browser must never write the
database, configuration, or service files directly.

The responsive operator view is one bounded, snapshot-consistent controller
projection. It presents exact task counts, the canonical attention predicate,
active claims and current capability readiness, local integration/publication
evidence, and latest audit records; unknown capacity remains unknown. A worker
reporting success is not acceptance, `SIMULATED` means local simulation, and
`READY_FOR_MANUAL_PUBLICATION` explicitly means not published.

### The sidebar and a safety bar (Stage 16c, D-024; FC-31.0, D-087)

Every page except the sign-in page has the same sidebar (256 px wide): the ChainFire Labs icon with **ForgeCommand** and a two-line tagline, **Work**,
**Your projects** (the reader's work projects, each with an icon and a word for its state, a badge when decisions are waiting, and **New project**), **Status**,
**Agent Map**, **Review**, **Skills and Tools** (one entry; the tool connections section of that page keeps its `#connections` anchor, issue row 82), **Account**, **Docs**, **Admin**, **Environments**, and at the bottom the person (name and role) and **Sign out**. The page you are on is marked in the markup
(`aria-current`), bold and highlighted, never by color alone. **Agent Map**, **Skills and Tools**, **Admin** and **Environments** are hidden until the controller says the reader may use them. Under 900 px the
sidebar folds into a menu button (`aria-expanded`, `aria-controls`) that opens it over the page; Escape and a click outside close it, and focus moves in and back. There is one dark theme
and no switch for it. The page head is the title, one line of state and the main actions at the top right; the footer is a centered link to chainfirelabs.com.

**Project rows (FC-32.1a).** Each project in **Your projects** has a "more" button (and the same menu on right-click) with only what the person's role and the project's state allow: **Rename** (in place, 1 to
120 characters), **Share**, **Archive** or **Unarchive**, **Delete** (the project's name typed to confirm), and **Recover** for a project under **Recently deleted**. A role that allows none gets no button. When live work refuses an archive or a delete, the confirmation window shows **End project** under its buttons for the owner or an administrator (a required reason, one end intent, then the window reads itself again so the action works without closing; keyboard and 360 px). A
project with more than one member says **Shared**. Archived projects sit under a collapsed **Archived** heading and are read-only; deleted projects sit under a collapsed **Recently deleted** heading (the
owner's own, or all for an administrator) with the date until which they can be recovered. The menu has `role="menu"` and `menuitem`, opens with the button, Enter, Space or the arrow keys, moves with the arrow
keys, Home and End, and closes with Escape (focus returns to the button) or Tab; every choice that changes something asks for a confirmation first and is sent as an intent with its precondition digest. The
sharing window lists the members (name and role), lets the owner change a role, remove a person or add one by typing the exact name or id of their account (nothing lists accounts), and is also opened by
**Share** in the project's header, which shows the members to everyone in the project. At 360 px the menu fills the width of the sidebar and every control is at least 44 px.

**Folders and the subject (FC-32.1b).** A person can keep their own folders in **Your projects**. Each folder is a collapsible section between the live projects and **Archived**; a project that is in a folder is shown
there and not again in the live list, and an archived project stays under **Archived** even when it is filed; it can be taken out of a folder but not put into one (unarchive it first). Every member can file a project, whatever their role, because folders are personal: **Move to folder…**
(a window that lists the person's folders and lets them make a new one) and **Remove from folder** are in the project's "⋯" menu, and **New folder** is a button after the live projects. A folder's own "⋯" menu has **Rename folder** and
**Delete folder** (the projects go back to the list; nothing else changes). Folders are saved with the same version check as the Agent Map layout; if another window changed them first, the sidebar says "Your folders
changed in another window; they were reloaded." and shows the saved folders. Folders grant nothing and never show a project the person cannot read. There is no drag and drop; every folder action works from the keyboard.
A project's header says what it was started on when that was recorded, as text: `Started on the repository group "label".` (only a person who may see the group sees its label; anyone else reads "Started on a
repository group."), `Started on the repository id.` or `Started as a new project named "name".`; nothing is shown when it was not recorded.

- **Work** opens first (`/`, `/work`, `/dashboard`) as **New project** (FC-31.5, D-108): the headline, three ideas, **Your requests** and **User attention
  required** as two collapsed lines, the message box docked at the bottom, and the review pages. Read-only with a read token; its buttons appear only with the matching
  action scopes.
- **Status** (`/status`) shows, in this order: the count cards (each a link to the list of that kind of work), the **Health** cards (Controller, Workers, Models),
  the **Cancellation log**, **Health summary** (one row per area: controller, model servers, qualification, gateway and listener, access tokens, disk and
  memory, runner directories), **Fleet and qualification**, **Jobs and their model lists**, **Workers and capacity**, **Recent events**, **Exact work counts**,
  **Active work items** and **Integration and publication**; every section after the log is a card that folds. It is read with the read scope; its controls
  (the qualification and model-list sheets, for example) appear only for a sign-in with the matching scope and each opens a confirmation sheet, so Status is
  not read-only for a person who may act.

**The safety bar** sits at the top of every page, under the menu bar on a narrow screen. It is compact (one wrapping row; while a sheet is open on a narrow
screen its switches are a strip pinned above the sheet, see "Confirmation sheets are modal dialogs") and shows, in
this order: the controller's state in words (**Running**, **Paused**, **Draining**, **Paused, workers
draining** or **Emergency stop**); the switches (**Pause** or **Resume**, **Drain** or **Resume workers**,
**Emergency stop** or **Clear emergency stop**), shown only when the token carries `control:switch` and
only the one that applies to the current state; and a one-line health summary prefixed by a word
(**Healthy**, **Attention**, **Problem**), which is a link to Status when it is not healthy. The switches
use the existing human-only intents: each opens a confirmation next to the bar that reads the current
state, names the effect and (for clearing the emergency stop) asks for a reason. Without the scope the
state and health line are still shown.

Health rows and the bar state their condition as a word and a mark, never color alone, and no notice or card
has a colored left edge (issue row 76). A row
the page cannot read is **Unknown**, not healthy. Every non-healthy row says what to do in a sentence.

**Refreshing.** Both pages refresh while visible every few seconds (8 s for the bar and Status; 4 s or
15 s for Work's requests), one request at a time, with longer pauses after errors (up to 60 s), and
pause entirely in a hidden tab (refreshing again at once when it becomes visible). **Updated N s ago**
sits beside **Refresh** (with "the last refresh failed; retrying" after any failed part); the manual button always works. The review page refreshes only its bar
automatically.

### Acting from the dashboard (Stage 16, D-022; request-centered in Stage 16b, D-023)

A device with an action token sees the actions in the authenticated dashboard; a read-only token sees
none. The Work page follows a request from a question to a result, in this order:

1. the sidebar and the safety bar (above);
2. **the headline and the message box** (FC-31.5, D-108: the "New project" screen), so the first thing a person can do is say what they want. The box is docked at the bottom and is the project's own message box; see "The Work page: the New project start view" below;
3. **Your requests**, newest first, each a card that shows its whole lifecycle inline (a collapsed line with a count until opened);
4. **User attention required**, only things that have a button or an answer, each saying whose attention it needs (a collapsed line with a count until opened).

The fleet, qualification, tokens, workers and events that used to be folded under the Work page are on
the Status page.

### Confirmation sheets are modal dialogs (FC-37.6a, D-111)

Every confirmation sheet, on every page, is a modal dialog, as in the approved prototype: a dimmed backdrop over the page, and a centered panel (at most 520 px wide; the approval and administrator
sheets, whose lists and previews are long, use 42 rem, as does the Agent Map sheet) that scrolls inside and keeps its buttons at the bottom right, in the product's colors with the warning border.
While one is open the page behind it is inert (it cannot be clicked, reached with Tab or read by a screen reader), the sheet is announced as modal (`aria-modal`), Tab and Shift+Tab go around inside it,
Escape closes it by that sheet's own rule (the sheet that ends other sign-ins ignores Escape while its request is being sent), focus stays in the sheet while a request is pending (the pressed Confirm is disabled and focus moves to the sheet's heading), and focus goes back to the control that opened it (to the page's
message line, or the page, when a refresh has replaced that control). The page behind does not scroll and does not move: nothing in a sheet scrolls the page.

The **safety bar is the one part that stays live**: it is not inert and is drawn above the backdrop, so Pause, Drain and Emergency stop are one click away with any sheet open. Using one of its switches
closes the open sheet first (as its Cancel does; a request already on its way finishes and says its result on the page as usual), then opens the bar's own confirmation. The line that says results
aloud (`bar-message`) is live too, so a result said while a sheet is open is still announced. On a screen narrower than 900 px, where the bar scrolls with the page, its controls (not its state, mode and
health lines) are pinned as an opaque strip at the top of the screen, above the backdrop, for as long as a sheet is open and wherever the page is scrolled; wide sets wrap to a second row, and a
person who sees no control gets no strip. The sheet, and the bar's own sheet, sit below the strip and never overlap it, and a short screen (a phone held sideways) still scrolls inside the sheet. With
no sheet open the page looks as it always did. The credential shown once on the Admin page is not a sheet and is not modal.

### The Work page: the New project start view (FC-31.5, D-108)

Reference: `ui-reference/work-new.png` (desktop) and `phone-work.png` (phone); the look is theirs, the names and sample data are examples. `/work` is a chat screen for a new project's first message.

1. **Header.** The page's heading is **New project**, with no line under it (a sign-in that may not send work keeps the heading **Work**). The rule that nothing starts until you confirm the plan is in the information text.
2. **Headline and explanation.** *Hello, <name>. What would you like to build?* (the name is the signed-in account's name, set as text; with none it is *Hello. What would you like to build?*), then the short label *Ask a question or describe the work* with an information button; the longer explanation (a question is answered in place, work is planned first and nothing starts until you confirm the plan) sits behind that button. Text only: no request, no model, no clock.
3. **Ideas.** Three neutral suggestions. One fills the box and puts the cursor in it; it never sends. They are hidden while the box has words in it.
4. **Two collapsed lines** under the ideas: **Your requests** and **User attention required**. Each is one line with a count in words (*2 requests · 1 waiting for you*, *1 item needs you*, *None yet*, *Nothing needs you right now*, *Could not be loaded*); what needs a person is marked with a triangle and its words even while the line is closed, and a link to `/work#needs-heading` opens the second one. They open in place and keep what the old panels held (Show cleared, Clear all finished, the request cards, the attention items and their buttons).
5. **The message box**, docked at the bottom of a wide or tall screen (on a phone it follows the two lines in the page's order, so nothing lies over the headline): the project's own box (its text area, **+** menu, **Queue** selected, **Steer** shown and disabled with its reason, the send button, the Enter hint with its link to the Account preferences). Enter follows the account's choice (here it can only queue). The box takes 100,000 characters; a refresh keeps your words (in this tab for this sign-in; options and attachments go back to their defaults), and they are cleared once a send has been answered. A change of person on the open page makes the page load again for the new person (FC-31.5a; where a page cannot reload it clears the box, files and options instead), and an empty requests list with something cleared says *None open*. While a send is in flight the options, the **+** menu and the files are locked and come back when it ends; if the project has not opened after about ten seconds the box is given back with *Sent. The project did not open. It is in Your requests.* With nothing in them neither line is drawn, so a first-time account looks like the approved screen: the attention line is hidden unless the address names it, and the requests line is hidden when the list is empty and one read of `/api/v1/requests?cleared=1` found nothing cleared (it stays when something is cleared or that read failed). That read is made once per page load while the list stays empty, and again only after the answer may have changed: the next time the list is empty after it held a request, after Show cleared is switched, and after a change of person. A line is never hidden while it is open or has focus, and it appears in place when its first item arrives. **+** holds **Files** and **Images** (the start view's limits from the capability registry) and **Skills**; nothing here is read or run.
6. **Options for this request**, one closed line under the box that names anything changed from the default: the repository, the group, the risk, the cloud choice (with its warning *Without cloud access this cannot be planned: no local planner is configured.* shown under the box without opening anything) and **Cloud access for your projects**. Cloud stays off unless chosen, and the default repository and risk are what they were.
7. **Sending** is `work.submit` with the parameters the old form sent (`request`, `risk`, `kind` `AUTO`, and as chosen `repository_id`, `group_id` with `group_snapshot` and `kind` `WORK`, `allow_cloud`, `document_ids`, `send_anyway`), bound to the digest the page just read. The answer names `work_project_id` and the page opens `/work/<id>` with the message showing; without an id, or if the page cannot move, it stays with the same words as before. A refusal, a changed state, an unknown outcome (selecting Queue again from the same open page, within 15 minutes, sends the same key and the same words, so it is the same request if nothing else was done on the page first (any other answered action drops the held key on purpose, and the page says so); after a reload, in another tab or later it may be sent again, and the page says look first), a replay (*It was done earlier*) and a failed upload all keep the words in the box, and the page never sends them again by itself.
8. **A sign-in that may not send work** sees a plain statement where the box would be (*This sign-in can read the Work page but cannot start work, so there is no message box here. To send work, ask an administrator for that permission, or sign in with an account that has it.*); the two lines still read.
9. **Phone width.** The box is not docked (it follows the two lines). No horizontal scrolling at 360 px: the box is one column wide, the send button stays on one line and the count is read aloud rather than drawn.

### The Work page: one project (FC-31.1, D-088)

The Work page has two views on one page. `/work` is the start view above (the New project view, below). FC-31.5 replaced its time-of-day greeting with the New project headline. `/work/pj-<16 hex>` is one project; the project is named by the address path, never by a fragment (any single segment under `/work` serves the page; a deeper path is a 404). An address that is
not a project id, and a project the reader may not see, get the same plain "This project was not found" view with a way back. The generic sections stay in the page (hidden in the project view, not removed).

In the project view, in focus order:

1. **Header.** The project name is the page's heading. Its state is a pill with a word (**Active**, **Paused** with a mark, **Ended**, and so on), the reader's role is written ("Owner", "Collaborator", "Viewer", "Administrator"), and decisions
   waiting are a link to the message of the newest one (FC-31.2). **Project controls** (FC-31.2, D-090): **Pause** and **Resume** (collaborator or owner), **End** and **Continue** (owner; Continue only when the project is Ended). Each is shown
   for the state it fits and disabled, with the reason in words, for a role or sign-in that may not use it. Each opens the confirmation sheet; End requires a reason and says what stops (requests not finished, queued messages withdrawn, nothing deleted,
   a cancellation and not a failure); when some items cannot be stopped the sheet stays open and lists them (ids under Technical details) and offers End again. While a project is paused the header says since when and why. A search box looks in the project's messages.
2. **Thread** (`role="log"`, polite, "Project messages"). It opens on the newest 50 messages at the bottom, loads earlier pages (200) when scrolled near the top or on **Show earlier messages**, keeps the view on
   the same message, and never cuts a body. Each message names its author in words (You, A person, The controller, An agent), the time, and the body as text with its line breaks; an agent's own words carry
   **Agent text**. A request with a review page links to it. Every message has an id and **Copy link**, which gives its path (`/work/pj-.../m-...`, never a fragment); opening that path loads the thread around the message, highlights it, focuses it and announces it politely, with a way back to the newest messages, and a message that is not found falls back to the newest page with a sentence that says so.
   A decision row carries a **decision card** (FC-31.2): a radio group of the Recommended answer, an Alternative and **Other** (words, at most 8,000 characters, only where typed answers are allowed) with nothing chosen for you; **Send answer** (off until you choose) sends the answer directly, with no confirmation sheet (FC-31.7b); an answered, settled or expired question shows its outcome and no controls; a viewer, or a sign-in that cannot act, sees the card read-only with the reason. A step sent back by a person shows "Sent back with direction: ...". New messages are read on the page's own poll (never a push). More than 48 px
   above the bottom a **New messages** button shows and jumps to the first new message; within 48 px the view follows. A search result loads the window around that message, with a way back to the newest.
3. **Activity pill** (FC-31.3, D-091). Between the thread and the Queued box, built the same way: a header that stays put, and a click (or Enter or Space) opens the detail below it; a second click closes it, and `aria-expanded` follows. Closed, it says
   "No agents working" or "N agents working · M waiting · K blocked" (blocked in the warning color and with a mark, never color alone), and, when some live tasks are in a project area the reader may not see, "and X tasks not shared with you"; those tasks
   are only counted, never named. Open, it lists each agent with its state as a word, its tasks and the newest thing each did (and the last ten events of each), as plain text, with a filter ("All agents" to start) that survives refreshes while the project is
   open. It is read on the page's own poll; the detail is asked for only while it is open, and there is no new timer.
4. **Queued box.** Above the message box, with no divider: a header, **Queued (N)** with "They run after the current step.", that opens to each waiting or started message's place, text (three lines, then
   **Show all**), state word and author (it opens by itself once when the person queues a message, so the new line is seen); **Withdraw** only for its author, a project owner or an administrator while it is waiting, after a
   confirmation sheet. Empty, it is a single line, "Nothing queued".
5. **Message box.** Up to 20,000 characters with a count; **Queue** (the normal send: it runs after the current step) or **Steer** (to the running work, read at its next checkpoint, never an interruption;
   unavailable with a plain reason while nothing runs). Enter sends the chosen way, which starts as the person's account preference (Queue when it cannot be read); Shift+Enter adds a line; the hint links to
   the Account page. It is disabled with the reason for a viewer, a project that is not active and a sign-in that cannot send work. A failed send says what failed, why and what to do, keeps the text, and a
   stale or unanswered send is never repeated unseen (an unanswered one is repeated only when the person selects send again; from the same page, within 15 minutes and until it is reloaded, that carries the same request key and is treated as the same request, and after a reload it may run again, so the person looks first).
   **The + button** (FC-31.3), first in the bar under the message box, opens a small menu (arrow keys move, Escape closes it and returns focus to the button) built from the capability registry (`GET /api/v1/capabilities/deployment`, read when the project opens and again after five minutes at most):
   **Files** and **Images** attach files and pictures to the message when the registry says this reader can (the limits are the registry's); otherwise they are shown disabled with the registry's reason as visible text; **Skills** lists the skills the reader may see, and choosing one types the sentence
   `Use the skill "<name>".` at the cursor, which assigns and approves nothing. With no skills it says "No skills are available to you"; for a reader who cannot send the button stays available and Skills says "You cannot send messages in this project."; when the registry cannot be read every entry is disabled and the menu says "Capabilities could not be read; try again shortly".

The composer stays visible at the bottom on a phone; targets are at least 44 px; there is no sideways scroll at 375 px. The person's Enter choice lives on the account (Account, Work preferences).

All of it obeys the same rules as every other interface:

- **Facts first, in words.** Each action shows what it depends on before it asks: an approval shows
  the controller's summary (goal, files and line counts, checks, reviewer's verdict, risk, what
  approving does) and a bounded **Show diff**; a switch shows the current switch state; a cancel shows
  the task's state and that its worktree and results are kept.
- **One explicit confirmation.** The confirmation is a modal dialog (FC-37.6a, D-111, below): it opens
  centered over a dimmed page, keyboard focus moves into it, it takes a reason only where the intent
  needs one, and names the effect. Closing it with Escape or Cancel decides nothing, and focus goes
  back to the control that was used.
- **Honest outcomes.** The result is written in plain English. "This changed while you were looking"
  refreshes the screen and decides nothing. If the controller does not answer, the page says it does
  not know whether the action happened and offers to resend the same request safely.
- **A request card says what the controller is doing, and why it waits.** The card shows the person's
  words; "Answering as a question" or "Planning as work" with a one-sentence reason and a one-click
  switch that is offered only before anything runs; a **Cancel** button while the request is being
  sorted, planned or answered; the answer (for a question, shown as the model's words); the plan with
  Confirm and Discard (for work); then live status in words (Queued, Working, Checking, Ready for
  review, Done) with how long each task has been in its state. When something waits, the card says why in plain words and puts the action beside it as a
  button where one exists: "no worker is configured for the role this task needs, so waiting will not
  help; cancel it or have the operator add the role". A task the controller refuses forever says so
  and offers **Cancel**. Raw state codes and `forgecommand` commands are never the only explanation or
  the only action.
- **The review page.** When work is ready, the card links to `/review/REQUEST_ID`, a page of its own:
  what was done (built from controller records, never only from the worker's claim, and every
  worker or reviewer statement labeled as a claim), files changed with line counts, a paged and
  bounded diff, the checks and their results, the reviewer's verdict and reasons, the risk,
  **Approve**, **Reject** and **Retry** (each with its facts and a confirmation), and next steps
  including the commands for publishing by hand. After publication it shows the remote branch.
- **User attention required has buttons.** Every item offers its action as a button, or explains in words why
  none exists, and shows its facts inline. A `forgecommand` command may appear only as a secondary hint.
- **Updating without surprises.** The page refreshes by polling at a bounded interval, stops while the
  tab is hidden, and resumes (with an immediate refresh) when it is shown again. It does not move
  focus or scroll while it refreshes.
- **Accessible and phone-friendly.** Every control has a visible label; results, request states and plan
  states are announced politely; focus moves into the confirmation and returns to the button afterward;
  no state is shown by color alone; buttons are at least 44 pixels tall and stack to full width on a
  narrow screen; the review page reads in one column on a phone.
- **Secure by default.** No third-party script, no inline script, a strict content security policy,
  the token in the tab only (or in this browser's local storage only when the person chooses Remember this device), and no action that can push, publish, merge or deploy.

### The Agent Map (Stage 22, D-062 to D-068)

The **Agent Map** (`/agent-map`, an item in the sidebar) answers one question: who is doing what right now, and what work links them. It is a map of the configured agents, the approved machines, the
requests, plans, tasks and attempts, built from controller records only, and it lets a person act on work. It keeps every promise of the Work page: facts first, one explicit confirmation, honest outcomes, nothing shown as
true because a worker said so. The full guide is [The Agent Map](guides/agent-map.md); the data is [Agent Map API](agent-map-api.md).

- **States.** The controller gives every node one of seventeen conditions, in words, with a mark and a shape: running (**Being worked on**), hold requested, held (**Waiting: held by a person**), blocked (**Blocked:**
  and the cause, naming the skill or connection when the cause is an unavailable capability, or **reason unknown**), stop requested, **Unable to confirm the stop**, stopped (by a person, by an automation principal, by the controller, replaced by a corrected plan, or "who is not recorded"), **Review
  required**, needs a person, approved not published (approved in SHADOW mode, waiting for publication, nobody needs to act), waiting, done, failed, and for a configured agent idle, in use or not available. A value the page does not know is shown as "Not recognized", never guessed. Three labels may sit beside a
  state in words: **Review**, **Replanning** and **Plan expired**; a red node keeps its red state with the label beside it, so both are visible at once. **Color and Icon Mapping**, below the map and in the list view, lists
  every one (below the map it and **How to use the map** are dropdowns that start closed). **FC-33.3:** a node is a card (name, kind, status line with its own mark); a configured agent or machine that is not answering is **Disconnected** (a seventeenth condition, schema 1.1 of the map), hidden until **Show disconnected** is chosen, with the count of hidden ones always shown; a fixed, read-only **Controller** card shows the controller's own state as the safety bar does.
- **Rules about states.** A stop request alone is never "Stopped": the node says **Stop requested**, then **Unable to confirm the stop** when the proof has not come by the deadline (an administrator's setting, 120
  seconds by default) or the controller cannot find when the stop was asked for, and **Stopped** only when the controller recorded that the work ended. A cause the records do not give is "reason unknown", and nobody is
  named as the author of a stop unless the record says so and the reader may see everyone. A worker, model or terminal saying "done" or "stopped" changes no state.
- **Actions.** Six, each in the node menu and in the panel: **Steer**, **Hold**, **Release hold**, **Cancel the task** (shown as "Cancel the task…"), **Respond** and **Stop the whole set** (a separate, labeled action that lists every task it will stop).
  An action is offered only when the person's sign-in may send it and the node's own records fit it. Each is the same intent the Work page or the command line sends, so each leaves the same audit rows. The map has no
  pause (no agent can be paused), no start, no approve or publish, and no reassignment of work to another agent; it never moves work silently.
- **Confirmations.** Choosing an action opens a modal dialog that **reads the controller's current state** and shows it in words (for a set, every task), names the effect on its button, asks for words only where the
  intent needs them (a direction up to 20,000 characters, directions up to 1,000, a reason where one is optional) and sends nothing until the button is pressed. Every action carries the attempt the person was looking
  at; if it is no longer the task's current attempt the controller refuses and does nothing.
- **Error wording.** Plain, specific and never a raw code: "This changed while you were looking. The facts above were read again…" (nothing was decided), "This command was for attempt X, but the task has moved on to Y.
  Nothing was done. Look at the task again and decide.", "Your sign-in ended. Sign in again, then come back to the map. Nothing was done.", the controller's own words for a refusal, and, when the controller does not
  answer, "it is not known whether this was done", with the same request sent again safely. For a stopped task whose cause is not recorded, Respond says the controller will not guess and does not let the person send.
- **Privacy.** A task in a project that is not shared with the person is only a shape ("a task in a project not shared with you") with its state in words; it has no name, link, action, cause or author. A link goes only to
  a page that holds the task for that person.
- **Layout.** Positions are saved for the person and the project, survive a restart, and change no work. A second window's save is refused rather than overwriting the first.
- **Accessibility.** No state is shown by color alone (words, a mark and a shape). Every node, menu and badge is reachable by keyboard (Tab, arrow keys, Enter or Space, the Menu key or Shift+F10, Escape), and a node can be dragged (its lines follow live) or, once selected with a single click, moved with the arrow keys (16 pixels, 64 with Shift; saved like a drag; announced on the first move and then every five steps; the focus stays on the node); the confirmation traps focus, closes with Escape and returns focus; every control has a visible focus outline; the map respects reduced motion; a **List view** gives the same information as two tables for a screen
  reader; messages are announced.
- **Refreshing.** The map is read when it opens and every ten seconds while the tab is visible, stops while hidden, backs off to a minute after errors and keeps the last map with a note that it may be out of date.

### Repair, approval, and cancel

An agent may make one bounded repair after a failed check or review. The repair
must show the reason, files, and new check result. A second failure stops and
asks a human. A changed candidate first becomes `HUMAN_APPROVAL_REQUIRED`.
After explicit local approval and verified integration it becomes
`READY_FOR_MANUAL_PUBLICATION`, shown as “complete locally, not published.”
An attestation may be `RECORDED`, but `VERIFIED` requires independent exact
evidence. Neither state becomes `ACCEPTED` or `PUBLISHED` through this flow.

Approval screens show the diff, checks, model/agent identities, warnings, and
copyable rollback commands. Cancel asks for confirmation and for a reason (1 to 500 characters, shown in the Status log with the person's name and kept in the audit record), stops new work,
preserves partial local work, and shows where it can be inspected. Reject is **Reject with direction**: it requires a direction and says "Rejecting sends the step back with your direction. It does not cancel anything."; cancel and failure stay
visually and verbally distinct. Recovery is
an explicit action that reconciles saved work before retrying.

### Attention walk-through

`forgecommand attention` lists everything waiting on the operator (approval
decisions, failed runtimes to acknowledge, publications to confirm, blockers to
clear) and, in an interactive terminal, guides through each one. Each item shows
the facts from durable controller state (not worker or model claims; evidence is
labeled as such), the operator's choices, and what each choice will do. Single
keys navigate: `a` approve, `r` reject, `t` retry, `c` cancel, `k` acknowledge,
`p` publish, `d` page the full diff, `s` skip, `q` quit.

When a reason is required, the operator sees a suggested default that can be
accepted by pressing Enter. Each choice is re-verified at decision time by
precondition digest; if the state has changed, the item is shown again with
“this changed while you were looking.”

Without a terminal (or with `--list`), the command prints the numbered list and
shows the exact equivalent direct command for each item.

### Model swap

Model changes use a separate guided flow. It displays current and proposed
profiles, endpoint identity, roles, hardware/resource evidence, and rollback.
The user confirms the service restart separately. ForgeCommand starts no duplicate
server owner, performs the quick qualification, and automatically returns to
the last known-good profile on failure. A complex local-only request fails
closed if the selected local model is advisor/reviewer-only.

The automatic return is not part of this release. Today, if the requalification
fails, nothing is activated and the changed endpoint takes no work. A person
either fixes the cause and resumes the change, or reverts the model server and
runs `forgecommand model rollback`. The failed command, `forgecommand model
restore-guide --endpoint ID` and the Fleet page list the steps for reverting the
model server from what was recorded; the person carries them out. Rollback
checks the server through the identity sources declared before the change, read
from the change's verified backup of the configuration. The steps name only the
configuration files that changed when the path and digest of each file are known
for before and after the change. The endpoint's entry keeps them with its
recorded identity, so this holds for an endpoint's first change too. An entry
written by an earlier release has none until its identity is recorded again.

### Manual publication

When local work is ready, ForgeCommand presents `READY_FOR_MANUAL_PUBLICATION` in
plain language: “Your local change passed its checks and is ready for you to
publish.” It provides a diff, checklist, exact base/candidate identifiers,
copyable commands, and optional external branch or pull-request evidence.
ForgeCommand may help prepare evidence but must say “not published” until an external
receipt is independently verified. Publication commands include an expected
base/candidate SHA preflight, never force-push, never target the default branch
implicitly, and expire when the expected ref changes.

## Notifications and errors

Notifications are available in the terminal, dashboard, and desktop. They are
sent for approval, clarification, blocked work, failure, unavailable service or
model, and local completion. Slack and mobile notifications are deferred.

A clarification returned before any durable work item exists is shown in the
terminal only, because the preview contract guarantees that this path writes no
state. Dashboard and desktop clarification begins only after a work item is
durable. This keeps desktop presentation derived from controller-owned truth
instead of creating an untracked notification side channel.

Every message has a short title, what happened, why it matters, one next action,
and an advanced-details disclosure. Use calm language, never expose secrets or
raw provider stderr, and distinguish “unavailable,” “not qualified,” “failed
check,” and “waiting for approval.” Unknown measurements are shown as
“unknown,” never as zero.

## Progressive disclosure and accessibility

The first view contains the decision and next action. Technical evidence,
provider names, command lines, logs, and timing details are expandable. Every
action is keyboard reachable, has a visible focus state, a text alternative,
and a non-color status label. The UI supports reduced motion, high contrast,
screen readers, 200% text zoom, and copy buttons that also expose selectable
text. CLI output remains usable without a TTY.

## Command-Line Interface (CLI) and dashboard parity

Every Workstation v1 dashboard status view has a documented CLI equivalent.
Optional trusted-access approval/cancel buttons create the same authenticated
controller intents as their CLI commands; they never write storage directly.
Both surfaces use the same controller state, IDs, terminal status, warnings,
and confirmation policy. A dashboard refresh must not create work; a CLI watch
view must not replace the controller service.

Every copied command is shell-safe: arguments are quoted, paths are absolute or
explicitly resolved, placeholders are visibly marked, and destructive or
remote commands are never hidden in a copy action. Before any publication or
branch action, the command checks the expected base/candidate SHA and refuses a
changed ref.

## Experience targets

- Setup wizard: first actionable screen within 1 second; prepared-machine
  completion under 15 minutes, excluding downloads, builds, and provisioning.
- Local status and dashboard refresh: target under 1 second, bounded at 3
  seconds before showing “still checking.”
- Prompt acknowledgment: target under 2 seconds, with a visible Preparing
  state while planning continues.
- Clarification and approval screens: render immediately from saved state.
- Service/model checks: show progress within 1 second and a bounded timeout with
  rollback guidance; never wait indefinitely.

Targets are usability goals, not permission to weaken safety gates.

## UX acceptance tests

1. A new user can complete `forgecommand setup` with explicit repository roots and see
   the normal profile without a LAN scan or silent overwrite.
2. Existing Herdr and systemd installations are detected and offered for import;
   an operator can cancel without changing them.
3. `forgecommand run "Fix the failing test"` creates an editable impact preview without
   requiring scope/check/risk vocabulary.
4. A multi-repository preview lists every repository and requires confirmation
   after an edit.
5. An unqualified model override is rejected with a plain-language reason and
   no work is started.
6. Identity/configuration/hardware changes trigger quick qualification before
   activation; service restart requires a separate confirmation.
7. A complex local-only request cannot route implementation work to the
   advisor/reviewer-only model.
8. One bounded repair is offered after a failed check; the next failure stops
   and asks for a human.
9. Dashboard and CLI show identical state for working, blocked, approval,
   cancellation, recovery, and local completion.
10. Approval shows diff/check/model evidence; cancel preserves partial work;
    recovery reconciles before retry.
11. A changed candidate becomes `READY_FOR_MANUAL_PUBLICATION` with copyable
    commands and an explicit “not published” statement.
12. Notifications appear in terminal, dashboard, and desktop for every listed
    durable event, while Slack/mobile are absent. A pre-persistence
    clarification remains terminal-only and leaves no durable side effect.
13. Keyboard, screen-reader, reduced-motion, high-contrast, zoom, and no-TTY
    checks pass for the setup, prompt, approval, cancel, and failure flows.
14. Inspect mode leaves database, services, model files, worktrees, branches,
    and refs unchanged; its digest is recorded in the preview and required by
    apply.
15. A valid but unqualified endpoint manifest imports as `UNQUALIFIED` or
    `UNAVAILABLE`, remains non-dispatchable, and becomes eligible only after
    the relevant qualification passes.
16. Workstation v1 serves read-only data on loopback; a non-loopback Conductor
    bind is rejected, and trusted-access actions are controller intents rather
    than browser database/config/service writes.
17. A changed candidate follows `HUMAN_APPROVAL_REQUIRED` → explicit local
    approval and verified integration → `READY_FOR_MANUAL_PUBLICATION`; an
    attestation is marked `RECORDED`, exact independent evidence is required
    for `VERIFIED`, and no screen claims `ACCEPTED` or `PUBLISHED` without an
    external receipt.
18. The Agent Map shows every state of its table for nodes built from real records; a stop is never shown as
    stopped before the controller has proof; steering turns only the steered task's node orange, and only for a
    corrected plan; an older revision cannot be approved after a newer one exists; an unavailable agent is named
    and nothing is reassigned; every link opens the task it names; a saved layout survives a restart; and the map,
    the Work page and the command line write the same audit rows (`tests/test_agent_map_acceptance.py`).

## Data and trust boundaries

All data, worktrees, logs, model configuration, and evidence remain local by
default. Endpoint import reads only the selected file. LAN discovery is never
implicit. Remote publication, deployment, credentials, and external claims
require their own explicitly authorized, independently verified flow.
