---
name: Review a change
description: Review a change against a fixed checklist of correctness, security and missing tests, and state each finding plainly with where it is.
---

# Review a change

Use this when you are asked to review a change (a diff, a branch or a set of files) and report on it. Do not change the code under review unless the task says so.

## The checklist

Go through these three, in order, every time:

1. **Correctness.** Does the change do what the task says? Look for wrong conditions, off-by-one errors, unhandled empty or missing values, error paths that are ignored, and behaviour that changed without being asked.
2. **Security.** Does the change trust input it should not, build a command or a query from text, write or read outside the place it should, widen permissions, log or store a secret, or turn off a check?
3. **Missing tests.** Is each new or changed behaviour covered by a test that would fail without the change? Name the behaviour that has none.

## State findings plainly

For each finding write one entry:

- **Where:** the file and line or function.
- **What:** what is wrong, in one or two plain sentences.
- **Why it matters:** what could go wrong for a user.
- **What to do:** the smallest fix you would suggest.

Put the most serious first. Write what you saw, not what you suspect: if you could not check something, say so.

## When nothing is found

Say "No findings" under the heading, and name what you did check. Do not invent findings to look thorough, and do not praise the change instead of reviewing it.
