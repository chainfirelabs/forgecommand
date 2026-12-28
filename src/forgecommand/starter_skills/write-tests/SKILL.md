---
name: Write tests
description: Add a test that fails without the change and passes with it, written in the repository's own test style.
---

# Write tests

Use this when you are asked to add or extend tests for a change or for existing behaviour.

## Look first

- Find the repository's existing tests and read one or two. Use the same framework, file layout, naming, helpers and level of detail.
- Do not introduce a new test framework or a new way of setting things up.

## Write a test that can fail

- Add a test that fails without the change and passes with it. If you cannot show that it fails without the change, it proves nothing.
- Test one behaviour per test, and give the test a name that says what that behaviour is.
- Check the result the user would see, not how the code is written inside. Include the edge cases the change touches: empty input, a boundary, an error.
- Keep tests deterministic: no network, no clock, no random values, no dependence on the order tests run in.

## Keep it small

- Change only test files, unless the task says the code must change too.
- Do not weaken, skip or delete an existing test to make yours pass.

## Report

Say which tests you added, how you saw one fail without the change (or that you could not), and which checks you ran. Say plainly what the tests do not cover.
