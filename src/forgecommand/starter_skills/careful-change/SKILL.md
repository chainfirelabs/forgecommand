---
name: Careful change
description: Make the smallest change that does the task, check it, and say plainly what was not verified.
---

# Careful change

Use this when you are asked to change code, configuration or documents in a repository.

## Stay within the task

- Do what the task asks and nothing more. Do not tidy, rename, reformat or fix unrelated things on the way.
- Change only files the task allows. If the task needs a file outside that scope, stop and say so instead of changing it.
- If the task is unclear or two readings give different changes, say which reading you took and why.

## Make the smallest change

- Prefer the smallest edit that meets the acceptance criteria. Reuse what the repository already has before adding anything new.
- Do not add dependencies, new files or new settings unless the task asks for them.
- Never put a secret, a key or a password in a file.

## Check your work

- Run every check the task lists, exactly as listed, and read the result. A check you did not run has not passed.
- If a check fails, find out whether your change caused it. Fix your change; do not weaken or skip the check.

## Say what was not verified

End with a short plain account:

1. What you changed, and in which files.
2. Which checks you ran and what each showed.
3. What you did not verify, and why (for example, a check you could not run, or behaviour no test covers).

Never claim a result you did not see. Saying "not verified" is a good answer; guessing is not.
