# Use the Review page

See finished work that is waiting for your decision, read what was asked and what came back, and approve it, send it back or cancel it.

## What the page is for

The Review page lists the requests whose work has finished and now needs a person to decide. Nothing on it publishes anything: approving records your decision, and publishing stays a step you run yourself. Everything on the page comes from the controller's own records, and what the worker and the reviewer say is shown as their claim. The Review item in the sidebar carries a count of the requests waiting. The count is hidden when it is zero and shows 30+ when there are more than the page lists.

## Review

**Review** is the title of both the list and the page for one request. The line under it reads Finished work that is waiting for your decision on the list, and One request: what was asked, what came back, and what happens next on a single request, which also has a Back to the Work page link (it reads Back to Review when you came from the list). Both have **Refresh** and a note of when the page was last updated.

## The list

Open **Review** in the sidebar. Under the title it says Finished work that is waiting for your decision. There is one card for each request:

1. The title is the first line of the request, without Markdown marks such as a leading #, with the project (or repository) under it. Pills on the right give the state, Ready for your review, and then the risk (Low risk, Medium risk, High risk or Critical risk). The page for one request shows its pills in the same order. On that page the risk pill shows the risk the controller works with, which the changed files can raise above the one you chose.
2. What was asked shows the request in full, and What came back shows the result in one line. If no summary was recorded it says No result summary was recorded.
3. Technical details, closed by default, holds the request and step ids, the independent reviewer's lines and an Open the full review link.

When a request has a single step that is waiting for you, its card shows the decisions directly: Approve, Approve with direction, Reject with direction and **Cancel the task**. Only Approve is the orange button; Cancel the task is red, here and on the page for one request. Each opens a confirmation that says what it will do. Approve with direction approves the step and passes your words on to the rest of the work; Reject with direction sends the step back (see [Reject with direction](reject-with-direction.md)); Cancel asks you why (see [Cancel with a reason](cancel-with-a-reason.md)). A card with several steps, a whole set, a step that stopped, or nothing you can decide shows **Open the review** instead.

If your sign-in can read but not decide, the card says so and has no decision buttons. After you decide, the card leaves the list and the count in the sidebar updates. A request that is no longer waiting is removed and the page says so. If more than the newest ones are waiting, a line says Showing the newest and the number; approve or reject some to see the rest.

If nothing is waiting, the page says Nothing is waiting for your review, with a Go to Work button. If the list cannot be read, it says so and offers **Retry**. **Refresh** reads the page again, and Updated N s ago beside it says how fresh the page is.

## One request

Select Open the full review to see one request. A Back to the Work page link returns you to Work. If the review no longer exists, the page says Review not found, explains that it may already have been decided or removed or may belong to a project you are not a member of, and links back to Review. The page has these parts:

- **Summary**: what was asked, who asked, what was done (from the controller's records) and what the worker and the reviewer claimed. Their words are shown as claims, not as proof.
- A block for each step, with its state, the files changed, the checks the controller ran, and a **Show diff** button that loads the changes a piece at a time (**Show more** loads the next piece).
- **Next steps**: what is left for you after this. When nothing is, it says Nothing more is needed from you right now.
- For work across several repositories, a section headed The whole set, with one decision for every repository together (see [Reject with direction](reject-with-direction.md)).

A step that stopped offers its own buttons, such as **Retry** or **Retry with directions**, and **Acknowledge the failed worker** when a worker failed; each asks you to confirm first and keeps the result already produced. In a step the button reads **Cancel the task** too, as on the Work page and the Agent Map.

After a required check fails for good, the same plan is not tried again, because it would fail the same way. The card names the check and the end of its output, and offers Plan again with directions and Cancel the task. A suggested direction ("Make the required check ... pass") is listed under What will help, and you can type it into the directions box and change it. Retry does not appear, and `forgecommand task retry` says the same in words.

When a step has used all of its attempts for another reason, such as a worker that stopped or left no result, the card lists each attempt: why it stopped, the check that failed, the end of its output, and what the worker said. It offers two choices next to Cancel the task. **Retry with directions** gives the same plan one more round of attempts, up to the limit the project's policy allows, and needs your directions. Plan again with directions asks the planner for a new plan that you confirm before anything starts. The directions box already holds a suggested direction for the cause, which you can change. When the last two attempts stopped for the same reason, the card says another retry is likely to fail the same way and recommends Plan again. If the policy allows no more attempts, only Plan again is offered. On the command line, `forgecommand task retry-with-directions` followed by the task and your directions, with `--another-round`, does the same as Retry with directions.

## Summary

This card sits at the top of a single request, under the words WHAT WAS ASKED, with pills for the request's state and its risk. When a step's changed files raised the risk, the card adds a Risk line such as High (you chose Low).

- You asked for shows the request. A request written in Markdown keeps its headings, lists and code blocks, and a long one shows its first part with Show the rest of the request under it. Below it is the Repository, a new project's name, or a Group with its repositories.
- Asked by appears when a name was recorded, and Shared with you says what you can do with a request shared with you.
- Once there is a result, What was done (from the controller's records) gives its headline. The independent reviewer's verdict and each labeled claim follow, with the step's name where the claim belongs to one.

It has no buttons. While loading it says Loading the summary. If the review cannot be read, it says Not shown: the review could not be read.

## This step

A step's block is headed with its title. A step that has none is headed This step. Pills show its state and, when there is a result, its risk. When the changed files raised the risk, a sentence under the heading says what you chose, what the controller raised it to and which files did it. Low and Medium work may be checked by a reviewer model under the review rules. High and Critical work is never reviewed automatically, so a person reviews every such step. A local model may not review its own work, so an independent review may need a cloud reviewer, or else a person. A repository, a note that it builds on earlier approved work, or the reason it is waiting or stopped can come first.

When there is a result, the block shows the goal, the attempt number out of the number allowed, a table of changed files and the checks the controller ran. When the step stopped on a failed required check, the block names that check and the end of its output. With nothing to show, it says No check results are shown for this task. The independent review's decision and the reviewer's reasons follow (or No independent review was recorded for this task), then the worker's own summary, marked as not verified. The page shows the first 300 characters of that summary. When the summary is longer, Show the whole summary opens the rest (up to 4,000 characters), and a summary longer than that comes with a sentence giving its full length. A warning says Lower trust when the step ran without a user namespace. Advice about the approval, when there is any, is labeled "Advice: a person decides" and never removes a decision button. For high and critical risk work the label is "High risk: a person must decide". When nobody could be asked, the block says "No recommendation:" and gives the reason.

### Where the files are

This block lists the project's folder, the worker's copy and the branch. A step with a folder of yours does not have it. If you are signed in on the controller's machine, the block shows the paths. For anyone else, it says the folders are on the controller's machine and that a person signed in there sees where they are, so the page never gives a remote reader a path.

The buttons are the decisions your sign-in may take, and **Cancel the task** where the step can be canceled. **Declare the run ended** appears when the controller offers it for a run whose program was killed while the task still holds its slot. Its confirmation asks why, and the controller checks again that the program is gone. If your sign-in cannot take any of the offered decisions, the block says Your sign-in can read but not decide.

After approval, a publication shows the commands for you to run. **I have run them** records that you did and asks the controller to check the remote branch; nothing is pushed. **Verify now** checks a recorded publication that is not yet verified. Each opens a confirmation first. A controller locked off the network shows the workstation command in place of **Verify now**.

A step with a folder of yours also shows Your folder, with what the last write did and the choices the controller offers, each with its own confirmation. Technical details, closed by default, holds the task id, plus the branch and write details when they exist.

## Next steps

This card comes after the steps, under the words AFTER THIS. It lists what the controller says is left for you, one line each, and has no buttons. After approval, a line names the branch the change is on and points to the commands under the step, From a terminal. ForgeCommand never pushes. When the project has no remote repository, the line says there is nothing to publish yet and that the approved change stays on its branch in the project's folder. With nothing left it says Nothing more is needed from you right now. If the review cannot be read, it shows Not shown: the review could not be read.

## The confirmation

Every decision opens a confirmation first. It names the step, says what will happen and asks for your words where they are needed: a reason (kept in the audit record) or, for sending a step back, directions. The window opens with the step's name and the size of the change, a closed section called What you are deciding on that holds the rest of the summary, and below it your words and the buttons, which stay in view; the cursor starts in the text box, or on Confirm when there is none. The controller checks the state again when you confirm, so a decision made on an out-of-date page is refused with a plain message and nothing changes. Select Cancel in the confirmation to leave without deciding.

## Approve for publishing

When a finished change belongs to an environment and waits for your approval, its step shows **Prepare for publishing**. You need the approve right on the project (the person who asked for the work counts) and a sign-in that can approve. Approving here only records that the change may be published; ForgeCommand still never pushes, and the commands stay yours to run.

1. Select **Prepare for publishing**. Type the target branch as a full name, a new branch name such as refs/heads/my-change and not the project's default branch, which the controller refuses. Type the commit the remote branch is at now, as 40 or 64 hexadecimal characters, or ABSENT for a branch that does not exist yet (git ls-remote shows it; the controller does not contact the remote). Give a short reason, up to 300 characters.
2. Select **Check the plan**. The controller builds the plan and the page shows it: the remote, the target branch, the remote commit, the candidate and integration commits, how many checks passed, when the plan expires and the first 12 characters of its digest. Read it. If the plan is too large to approve from a web page, the page says so and names the workstation command instead.
3. Type your password, or your authenticator code if you have one, and select **Confirm with your password or code**. The button names only what your account has. The confirmation works for this one plan, once, for two minutes, and is sent in the request itself, never in an address. A wrong password or code approves nothing and leaves you signed in.
4. When it succeeds, the step shows the commands for you to run, as for any publication. If a request cannot be confirmed to have arrived, select **Send again**: it is the same request and cannot approve twice. Any refusal says whether your confirmation was used; start again from the plan if so.

The plan is for you alone: only the session that prepared it can approve it, and it expires after an hour.

## From the command line

The same decisions are available with `forgecommand task approve`, `forgecommand task reject` and `forgecommand task cancel`, each with the task id; find the id with `forgecommand task list`. Approving a publication locally is also available at the workstation with `forgecommand environment approve-local`, which needs no confirmation of this kind; that stays the path for the workstation and for a plan too large for the page. A token that can only read sees the page but not the decisions; the page says to use a token issued with the dashboard-actions preset.

`forgecommand task approve` and `forgecommand task reject` take `--reason`. At a terminal, leave `--reason` out to get the guided view first, with the summary and a y/N question. With `--reason` the decision is made directly.

## Publish by hand from the command line

ForgeCommand never runs `git push`. For a publication intent (`INTENT_ID`) these commands are available:

- `forgecommand publication commands INTENT_ID` prints the commands you run yourself. It is read-only.
- `forgecommand publication status INTENT_ID` shows the recorded state of the publication. It is read-only. The state "complete locally; not published" stays until the remote shows the push.
- `forgecommand publication publish INTENT_ID` shows the same commands, then asks you to confirm that you ran them, and records and verifies the result. It needs a terminal. Without one it refuses and nothing is recorded. In `forgecommand attention`, press `p` for the same step.

Check the branch and commit in the commands before you run them. Never force-push, and never publish straight to the default branch.

## Decide a set of changes across a group

When a request spans a group of repositories, its changes are decided together as a set. `SET_ID` is the set id or the id of the request it belongs to.

- `forgecommand changeset show SET_ID` shows the set and what you may decide. It is read-only and prints a digest.
- `forgecommand changeset approve SET_ID --reason "why"` approves every repository's change together. `--directions` adds words for the rest of the request's work.
- `forgecommand changeset reject SET_ID --directions "what to change"` sends every changed step back. `--directions` is required.
- `forgecommand changeset stop SET_ID --reason "why"` stops every unfinished step. The reason is 1 to 500 characters. A terminal lists the steps and asks `Stop these N steps? [y/N]`. Without a terminal, run it with `--plan` to see the steps and a digest, then with `--confirm DIGEST` and `--reason`. There is no `--yes`.

Without a person at the keyboard, approve and reject need `--digest` with the digest `changeset show` printed, so the decision applies to exactly what was read.

Access is checked on every repository in the group. Asking for group work needs access at the level `forgecommand share grant --level edit` gives, or higher, on every repository, and asking never gives approve access. Approving the whole set needs approve access on every repository, and the person who asked does not get that from asking. Rejecting the whole set needs review access on every repository. In SHADOW mode approving merges nothing.

## Receive work in your own folder

After you approve a result, ForgeCommand can bring it into a folder of yours on the machine it runs on. Nothing reaches the folder until you press a button for it. ForgeCommand never pushes, merges into your branches or publishes. This works only in SHADOW mode, only for the person the folder is listed for, and only while the emergency stop is clear.

A folder without Git gets the changed files. Each file the write replaces or deletes is copied first, so the write can be put back. A folder with Git gets no change to its working files. ForgeCommand puts one bundle file inside `.git` and shows three commands for you to run.

### List the folder

An administrator lists the folders people may use, on the host: `forgecommand setup setting writable_folders --add /home/you/demo-work --account ACCOUNT_ID --plan` shows the change and a digest and writes nothing. Use `--remove` to take an entry out. The Admin page card Folders for receiving work shows the list and does not change it. With no entries, no folder is allowed. A folder name may not start with a dot.

To use a folder, go to New project on the Work page, type the full path in Work on a folder (optional, an absolute path), which sits above Options for this request, and select Check this folder. The check writes nothing. Agents work on a private copy and never touch your folder.

### Write the result

1. Approve the step as for any work. Approving writes nothing to the folder.
2. On the step's card on this page, in the block for your folder, select Write to my folder and confirm. Only the person the folder is listed for gets the button.

If the step builds on earlier steps, write those first, in order. The page names the ones that are waiting. A large write holds up other work while it runs.

For a folder with Git, the card then shows three commands: `cd` to the folder, a `git fetch` of the file `.git/forgecommand/WRITE_ID.bundle` into the branch `forgecommand/STEP`, and `git merge forgecommand/STEP`. Copy them from the page, because they carry this write's exact file and branch names. ForgeCommand runs no Git in your repository. Done means the bundle was handed over. The branch exists only after you run the fetch, and nothing merges until you run the merge. Remove the bundle removes only the bundle file. It does not undo a fetch or merge you ran.

### Put the folder back

For a folder without Git, select Put the folder back on the same card and confirm. Each file is restored from its private copy. Anything you changed since is left as it is and named. A restore that was cut short can leave a half-finished file beside yours; run it again.

If the folder's history moved (the folder is on a branch that does not hold what was imported before), the next import is refused. Switch the folder back to the right branch. If the history was really rewritten, an administrator runs `forgecommand folder history /home/you/demo-work` on the host to see the way forward, then `forgecommand folder accept-history /home/you/demo-work --commit FULL_COMMIT_ID --reason "why"`. It moves only ForgeCommand's own copy and does not change your folder.

### Refusals

Each refusal says nothing was written. These are the main ones, with the start of the sentence the page shows.

- "... is not in a folder that has been set aside for you to receive work in ..." means the folder is not listed for your account. Ask an administrator to list it.
- "... holds a .git file, which means it is a linked working copy or a submodule ..." means the path is not the main folder of its repository. Give the main folder.
- "A write to this folder is running now. Wait for it to finish ..." means only one write runs at a time. Refresh after it ends.
- "An earlier write to this folder did not finish, so a new one must not go over it. Put it back first ..." means a cut-short write may be partly written. Put it back on the step the page names.
- "This step builds on earlier steps that are not written to the folder ..." means steps are written in order. Write those first.
- "... holds a .git today, so it is part of a repository that is written with Git, not file by file" means a folder without Git now has a repository below it. Use Git there.
- "The folder's repository already holds the approved result ..." means there is nothing to hand over.
- "The branch ... is checked out in ..., so the result cannot be fetched into it." Switch to another branch, then write again.
- "The branch ... cannot be made in the folder's repository ..." means a branch of yours has a clashing name. Rename or remove it.
- "The bundle would be larger than ... MiB ..." Ask for a smaller piece of work.
- "... have nothing in common (for example, Git was added to the folder after it was first imported) ..." means Git could never join the two histories.
- "... is not the folder that was first imported under this name: it was replaced by another folder with the same path." Ask an administrator to look at it.
- "A later write was made to this folder and is not put back in full, so this one cannot be put back by itself ..." Put the later write back first.
