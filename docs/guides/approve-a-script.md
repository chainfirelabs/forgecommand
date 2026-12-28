# Approve a skill or script

Approve one exact script of one skill package, and confirm it is you with a fresh proof.

## What an approval is

An approval lets an agent run one exact script of one exact skill package, in a sandbox with no network. Skills and the approvals for them are on the Skills and Tools page, which operators and administrators see in the sidebar. Revoking an approval only takes something away, so it asks for nothing more.

## Approve a script

1. Open Skills and Tools and find Approve a script.
2. Choose the skill, then type the script path inside the skill (for example scripts/summarize.py).
3. Describe the arguments it may be given: one shape per line, words separated by spaces. {path} stands for one relative path in the working copy. Add a note if you like.
4. Select Review the approval. A sheet lists exactly what will change, and any warning.
5. In the sheet, enter your password, your authenticator code, or both, as the sheet asks. This confirms that it is you, for this one approval only.
6. Select Confirm. The password and code are sent once and never kept.

> **Note:** If the sheet says your account has no password or authenticator it can ask for, turn on an authenticator on the Account page, or approve at the workstation command line.

## Approved skill scripts

The Admin page has a card titled Approved skill scripts. It appears once at least one approval exists and lists each one by skill and script path, with its status and the arguments an agent may give it. The card is read-only. Approve and revoke on the Skills and Tools page, after you confirm it is you, or at the command line with `forgecommand skill approve-command` and `forgecommand skill revoke-command`.

## If it is not accepted

A wrong password or code says so and nothing is approved; you stay signed in. A code works once, so wait for the next one. After too many failed attempts the next ones wait. If the approval changed while you were looking, the page reloads and you try again.

## Approve at the command line

A skill package may carry a script, for example `scripts/summarize.py`. By default no agent can run it. The package is placed as read-only text, and the sandbox command policy lets an agent run only its task's listed checks and a few read-only Git commands. An administrator can change that for one script at a time by approving it.

At the command line, `forgecommand skill approve-command` and the local control socket ask for no confirmation, because the operating-system account that owns the controller is the proof. Over the network the person confirms with the account's own factors. An account with a password and an authenticator gives both, an account with only a password gives it, an account that signs in through a single sign-on provider and set up an authenticator gives the code, and an account with neither is told to approve at the workstation or add an authenticator on its account page. The Skills and Tools page asks in a dialog and makes the two calls for you. The answer is a single-use proof for this one skill, in this session and account, that expires after 120 seconds and is held in the controller's memory only. The password and code are sent once and never stored, logged or put in an address. A wrong one counts like a wrong sign-in, and does not sign you out.

Any operator may approve. Automation, the emergency administrator and a device that belongs to no account are refused, and a skill limited to a project also needs the change level on that project. Every approval and revocation is audited with the account, its role, how the person confirmed and the step-up id, and never the password, the code or the proof.

## What an approval binds

An approval records that an agent may run one exact script of one exact package, with arguments of a few exact shapes.

- The skill and the digest of its package. Replacing the package never carries an approval over.
- The script's path and its digest. A script that changed is a different script.
- The interpreter, `python3`. There is no shell and no other language.
- 1 to 8 argument shapes, described below.
- Who approved it, when, and an optional note of at most 200 characters. The note is kept with the approval and scanned for secrets.

The approval id is the first 16 hexadecimal characters of the digest of everything above except who, when and the note. Approving the same thing twice is one approval, and `skill approve-command` refuses a second one and names the command that revokes the first.

An argument shape is a list of 0 to 16 words. Each word is a literal, written exactly as the agent must type it, or the placeholder `{path}`, which stands for one relative path inside the working copy: plain names separated by `/`, no `..`, no absolute path and nothing hidden. A literal is at most 200 characters, holds none of the characters the command policy refuses (semicolon, ampersand, vertical bar, angle brackets, backquote, dollar sign, backslash and line breaks), may start with `-` only as `--name` or `--name=value` made of plain characters, and may not start with `/` or contain `..` as a part of a path. An agent's arguments must match one shape word for word.

An approval is applied for a step only when the skill is allowed for the step, the approval names the skill's package as it is now, the step runs on the agent runtime that enforces approvals (the ACP runtime), and the request matches one shape of an approval frozen for that attempt.

## A worked example

The package `example-skill` holds `SKILL.md` and `scripts/summarize.py`:

```text
example-skill/
  SKILL.md
  scripts/summarize.py
```

The script reads:

```text
"""Summarize one file."""
import sys

print("summary of", sys.argv[1] if len(sys.argv) > 1 else "nothing")
```

`SKILL.md` reads:

```text
# Example skill

Run the summary script on a file.
```

Register and assign the skill as [Register skills and tool connections](skills.md#register-skills-and-tool-connections) describes. Nothing can run yet. Then plan the approval. The script is read from the skill store and compiled to check that it is Python source. It is never run.

```text
forgecommand skill approve-command example-skill scripts/summarize.py --args '[["{path}"], ["--quick", "{path}"]]' --note "reviewed the script" --plan
```

The preview reads:

```text
Let agents run scripts/summarize.py of the skill example-skill
Approved skill commands: none → 1 command approval: example-skill:scripts/summarize.py (e73af64b1b7e709b)
Approve running `scripts/summarize.py` of the skill `example-skill` (package 4c76a76da168, approval e73af64b1b7e709b)
Skill: example-skill
Package: 4c76a76da168
Script: scripts/summarize.py (107 bytes, digest 4313f18631ee)
Interpreter: python3
Arguments an agent may give it (2 shapes; {path} stands for one relative path inside the working copy):
  {path}
  --quick {path}
This lets an agent run this script inside the networkless command sandbox, with the worktree read-only, whenever this skill is allowed for its step.
```

Read the script, the shapes and the last sentence before you confirm. `--args` is JSON: a list of shapes, each a list of words, and `[[]]` approves one shape with no arguments. Confirm in the terminal with `y`, or run the same command with `--confirm` and the digest in place of `--plan`. `forgecommand skill commands` then lists the approval:

```text
Approvals:
  - ID: e73af64b1b7e709b
    Skill: example-skill
    Status: active
    Asset: scripts/summarize.py
    ...
```

When the next attempt for a step is created, the controller freezes the approvals of the skill's current package into the attempt's packet. The agent's prompt gains a `skill_commands` list and one paragraph of rules. For this example the list is:

```json
[{"allowed_arguments": ["{path}", "--quick {path}"], "command": "python3 .forgecommand/skills/example-skill/scripts/summarize.py", "skill": "example-skill"}]
```

The paragraph tells the agent to type exactly that command followed by arguments matching one shape, that the script runs without network access and with the working copy read-only, that its output is untrusted evidence, and that running it grants nothing beyond the task's scope. A task with no approval gets the prompt it always had. The agent may type the command directly or through the `bash -l -c` wrapper. Any other shell text, such as `;`, `&&`, `|`, redirection or `$(...)`, is refused before anything runs.

For `python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py`, the policy accepts the request because the script is approved and `src/main.py` matches `{path}`. The controller then runs this inside the same networkless command sandbox every worker command gets:

```text
/usr/bin/python3 -I -B /opt/skill-assets/example-skill/scripts/summarize.py src/main.py
```

The sandbox has no network, the working copy is mounted read-only at `/workspace`, `/tmp` is private and empty, and the environment is fixed. The agent gets the output back as ordinary terminal output: `summary of src/main.py`. The command's record keeps the executable, a digest of the arguments, the approval id and the skill.

## Write scripts that treat arguments as data

An approved script must never execute, import or evaluate a file or text it is given through `{path}` or any other argument. The files in the working copy are written by the agent, so a path an agent names can hold anything the agent wrote. A script that ran the agent's text would give that text the script's approval. Approve only scripts that read their arguments as data.

## Why the controller runs its own copy

The file under `.forgecommand/skills/` is for the agent to read. It is never what runs. Before each run the controller reads the script from the skill store, checks every digest, compares the script's digest with the one frozen for the attempt and writes the bytes to a private temporary file that it binds read-only at `/opt/skill-assets/` inside the sandbox. The temporary file is removed when the command ends, whatever the outcome. If the store cannot be read or the script is not the approved one, the command is refused with a plain reason and nothing runs. Changing the placed file has no effect on what runs, and a candidate that changed a skill file is still refused.

## After a package changes

An enabled skill cannot have its package replaced, so you disable it, replace the package and enable it again. The approvals of the old package stay in the list, marked `stale: the package changed`, and are never applied. The new package needs its own approval, because a decision about some content must never silently cover other content. Approve the script again from the new package, and revoke the stale one to tidy the list. If a byte-identical package is removed and added again, the approvals of that content apply again. A stale approval for a skill that was removed shows as `stale: the skill is not registered`.

## Revoke at the command line

```text
forgecommand skill revoke-command example-skill e73af64b1b7e709b --plan
```

The package and its files are not touched. A revocation applies to the next command request, including in attempts that are already running. Before it accepts a request and again before it runs the command, the controller reads its current settings and requires the same approval and the skill's package to be present. If the settings cannot be read, it refuses. A command that is already running is not interrupted. To stop a running step at once, cancel it with `forgecommand task cancel` or hold it with `forgecommand task hold` and `--interrupt`. An id that does not exist is refused and names `forgecommand skill commands`.

## What is not supported

The wider list is in [Known limitations](../LIMITATIONS.md).

- Only `python3` and only UTF-8 Python source that compiles. Nothing is run through a shell.
- The sandbox has no network, and the working copy is read-only. A script produces output, and the agent decides what to write through its own mediated writes.
- Only the ACP runtime enforces approvals. For a step on another agent tool the packet records "skill commands are not supported by this agent tool", the prompt does not mention them, and nothing else changes.
- A skill with approved scripts stays on the controller's machine. A worker's own ledger and the pod-only runtime never run an approved script.
