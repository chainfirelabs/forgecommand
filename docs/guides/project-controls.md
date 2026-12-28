# Pause, end and continue a project

Stop everything new in a project without canceling it, end its work for good, or open it again.

## The project header

The project name is the page heading, with its state (for example Working or Paused) and Shared beside it when the project is shared. A quiet line under it says your role, how many people it is shared with, and how many decisions are waiting for you. The controls are at the top right: Pause, Resume, and End, which is drawn in red.

## Pause and resume

Pause is at the top right of the project header, beside the project name. While a project is paused, nothing new in it starts: no step of its work, and none of its queued messages. A step that is already running finishes its current step. Nothing is canceled and nothing is lost. The project shows Paused, and the header says since when and why. Resume is shown grayed out while a project is not paused, and says that the project is not paused.

1. Open the project and select Pause.
2. Optional: say why. The reason is shown in the conversation and kept in the audit record.
3. Confirm in the sheet.
4. When you are ready, select Resume. The steps start again as they would have.

> **Note:** A step you held yourself stays held when you resume the project, and pausing a project never releases a hold. The two are separate, and each is lifted only by a person.

## End a project

End is for work you do not want anymore. It cancels every step and request in the project that has not finished, withdraws the queued messages, closes the questions waiting for an answer without answering them, and marks the project Ended. What was already produced is kept, nothing is deleted, and this is a cancellation, not a failure.

1. Open the project and select End.
2. Read what will stop: the number of requests not finished and the queued messages that will be withdrawn.
3. Say why. A reason is required; it is recorded with each canceled item.
4. Confirm in the sheet.

If some items cannot be stopped, the project is not ended. The sheet stays open and lists what could not be stopped and why, with the ids under Technical details. What was stopped stays stopped. Use the End again button in the sheet to stop the rest.

You can also end a project from the Archive or Delete window in the sidebar menu. When work in progress stops the archive, the window says what is left and shows End project under its buttons. Give the reason and the project ends at once; the same window then lets you archive it.

## Continue a project

Continue is shown only when a project is Ended. It makes the project active again. Work that was canceled does not restart by itself: send a message to ask for it again.

## Who can do what

- Pause and Resume need the collaborator role or the owner.
- End and Continue need the owner.
- A control you may not use is shown disabled with the reason. The controller checks your role again when you confirm.

## Rename, share, archive and delete

The owner of a project, or an administrator, can rename it, share it, archive it and delete it. The controls are in the project's header and in the "⋯" menu beside the project in the sidebar.

- Share adds a person by the name of their account, in any letter case, or by the account id. Nothing lists the accounts for you. The person joins as a viewer, who can read the project, or as a collaborator, who can also ask for work in it. Only the owner changes who is in a project.
- Archive moves a project that has no live work to Archived in the sidebar, where it is read-only. Unarchive brings it back. If work is still going on, the window says what is left and shows End project under its buttons, as [End a project](#end-a-project) describes.
- Delete works the same way and also asks you to type the project's name. The project then waits under Recently deleted, where Recover brings it back until its purge date. The default is 90 days after the delete. After that date an administrator can purge it for good; see [Clean up old files](administer-from-the-cli.md#clean-up-old-files).

## Collapse the list of projects

"Your projects" in the sidebar is a button. It collapses and expands the whole list: the projects, New folder, your folders, Archived and Recently deleted. While the list is collapsed, a number beside the heading counts the projects that have decisions waiting. The choice is kept across reloads and windows.

## Sort projects into folders

Folders are your own. They grant nobody anything and never show a project you cannot read. Every member of a project has them, whatever their role.

- New folder, after your projects in the sidebar, makes a folder. A folder's own "⋯" menu renames it or deletes it, and the projects in a deleted folder go back to the list.
- Move to folder and Remove from folder are in the "⋯" menu beside a project. A project in a folder is shown there and not again in the list.
- An archived project stays under Archived. It can be taken out of a folder but not put into one, so unarchive it first.
- If another window changed your folders first, the sidebar says "Your folders changed in another window; they were reloaded." and shows what is saved.

## Projects started on a repository group

A project started on a repository group keeps its linked repositories in step with the group. A repository added to the group is linked. One taken out is unlinked, unless you linked it yourself. The project's conversation says so each time. If the group is deleted or replaced, the project keeps the repositories it has, and the conversation tells you to link or unlink them by hand. A link is only a record and gives nobody access to a repository.

## What this step is doing

On the Work start screen, a running step on a card under Your requests has this panel. It lists what the agent reports as it works: what it said, commands it started and finished, check results and files it changed. This is the agent's own account and is not verified. Only the controller's checks decide whether the work is accepted.

The panel shows the latest 30 entries and reads new ones while the step runs. Before anything arrives it says Nothing has been reported yet. It also says when the live view is not available for the step, when it could not be refreshed and will try again, and when older activity is not shown. For a step in a Kubernetes cluster, a block headed From the cluster (untrusted) adds what the cluster reports about the pod.

If you may direct the request, Add direction is under the list. Interrupt and redirect appears when the running step can be interrupted; it opens the same window with Interrupt the running step now already chosen. Nothing is sent until you select Add the direction. See [Add direction to unfinished work](ask-for-work.md#add-direction-to-unfinished-work).
