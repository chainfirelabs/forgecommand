# Cancel with a reason

Canceling a step asks you to say why, so that the Status page and the audit record show the reason later.

## Cancel a step

1. Open the step: select Cancel the task, on its card on the Work page or the Review page, or in its menu on the Agent Map. The button has the same name on every page.
2. Read what is kept. The worktree and anything already produced are kept; nothing is deleted.
3. Say why. A reason of 1 to 500 characters is required.
4. Confirm in the sheet with Cancel the task. The sheet's plain Cancel button only closes it and sends nothing.

The Review page is described in [Use the Review page](review-page.md).

On the command line, add the reason: `forgecommand task cancel` with the task id and `--reason`. A terminal asks for it when you leave it out.

## When Cancel refuses: a run that is stuck

A step on this machine is run by a small program that starts the agent and records how it ended. ForgeCommand ends the run by itself when it can prove that program stopped:

- The machine restarted while the step ran. The next time the controller checks its runs (it does so on its own, during recovery, and when you cancel), the run is recorded as failed with "The machine restarted while this step was running, so its agent stopped.", its open commands are closed and its slot is freed. The step is tried again if it has attempts left.
- The service or container was stopped. The program stops its agent first and records that, so the run ends the same way.

In both cases there is nothing for you to do, and a result the agent had already handed in is still checked as usual.

One case cannot be proven: the program was killed outright while the machine kept running (for example the system ran out of memory, or someone ended it by force). The step then keeps its slot, and Cancel refuses with a message that names the run and the command to use. An administrator can then declare the run ended:

1. Start an admin session first (see [the Admin session](admin-page.md#admin-session)), or work on the workstation itself.
2. Select Declare the run ended. It appears on the task's card on the Work page, on the Review page and in the Agent Map node's menu, only for an administrator and only when the run qualifies.
3. Say why. A reason of 1 to 500 characters is required and is kept in the audit record.
4. Read what will happen and confirm.

On the command line, `forgecommand runtime declare-ended` with the run id from Cancel's message and `--plan` shows what will happen and a digest; the same command with `--reason` and `--confirm` and that digest does it. In a terminal, leaving out `--plan` and `--confirm` shows what will happen and asks yes or no.

The controller checks again when you confirm, and refuses, changing nothing, while the program is still running (use Cancel then), when it cannot read this machine's boot identity, when the run was recorded before the machine last restarted (it ends by itself), or while a process of yours still uses the run's working files (stop that process yourself, then try again).

When it is done, the run is recorded as failed and declared ended by you, its open commands are recorded as stopped, and its slot is released. A cancel you already asked for then completes; otherwise the step is tried again if it has attempts left, or waits for your decision. Nothing is signaled and nothing is deleted: the working copy and any partial result are kept.

## Where the reason shows

The Status page lists the cancellation in the Cancellation log, and in Recent events, with who canceled it and why. The audit record keeps your account, not the word human. Never put a password, key or token in the reason; it is refused.

A cancellation is your decision, so it is shown as a cancellation, not as a failure.

## Automation

An automation principal may cancel without a reason and keeps a fixed one, but it is still named in the record.
