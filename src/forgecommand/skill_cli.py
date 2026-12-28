"""``forgecommand skill ...`` and ``forgecommand mcp ...`` (FC-20.2, FC-20.3, D-050, D-051, D-052, ECO-D-006): the skill and tool-server registry and its assignments at the workstation command line.

* ``skill list|inspect|effective``, ``mcp list|inspect``: what the registry and its assignments hold, and (``skill effective``) what would be effective for a project.  Reading changes nothing and
  starts nothing.
* ``skill add|edit|enable|disable|remove|assign|unassign`` and ``mcp add|edit|enable|disable|remove|assign|unassign``: every change is **one intent** through the controller's one write door
  (preview, precondition digest, audit rows).  The command line never writes the settings itself.
* ``skill validate`` (FC-20.5a) checks a skill's package against every configured kind of agent tool whose identity is known and keeps the verdicts (``skill_lint``).  It is one intent too
  (``skills.validate``, the rights of ``skills.change``), confirmed like a change because it writes a record, but it changes no setting and no status.  ``skill inspect`` shows the latest verdicts.
* ``mcp probe`` (FC-20.5b) asks an address-reached connection which tools it lists and keeps a health record (``mcp_probe``): the one command here that contacts an address and uses a stored key,
  and only the controller does it (cloud policy checked immediately before each message).  It is one intent (``mcp.probe``, the rights of ``mcp.change``) confirmed like a change, and it changes no
  setting.  ``mcp accept-tools`` is an ``mcp.change`` that declares the tools of the latest successful probe; ``mcp mark-read-only`` is an ``mcp.change`` with ``read_only_tools`` (an administrator's marks, FC-20.4b1).  ``mcp list`` and ``mcp inspect`` show the health (reading the kept records only).
* **Confirmation is a person's, or a digest's.**  In a terminal a change shows what it will do and asks y/N.  ``--plan`` shows the same and the precondition digest, then stops.
  ``--confirm DIGEST`` applies a plan non-interactively, only while the registry and the command are exactly what the plan described.  Without a terminal and without ``--confirm`` a
  change is refused and nothing changes.  There is no ``--yes``: a digest protects against a change between the plan and the apply.
* **A skill's package is read from a folder here, on this machine, by the person who owns the controller's state.**  Links, special files, deep folders, large files and anything that
  looks like a secret are refused before any intent is sent.  The package is stored by digest; the intent names it by that digest.  (``--plan`` stores the package too: the preview checks it
  against the store, and a stored package no entry names is immutable and harmless.)
* **Running a skill's scripts is a separate, narrow approval (FC-23.1, D-070).**  ``skill approve-command SKILL SCRIPT --args '[["{path}"]]'`` records that an agent may run that exact script of that exact
  package under those argument shapes, inside the networkless command sandbox (``skills.approve_command``).  It is confirmed like every change here, and it works **only at this command line**
  (never over the network, even for an administrator).  ``skill revoke-command SKILL APPROVAL-ID`` withdraws one (``skills.revoke_command``), and ``skill commands [SKILL]`` lists the approvals with
  their status (``active``, or ``stale`` when the package changed).  Neither command runs anything.
* **Fixtures check a skill's behaviour (FC-23.3, D-072).**  A package may carry fixtures (small throwaway repositories with an objective and an expected outcome).  ``skill fixtures SKILL`` lists them, their
  latest results for each kind of agent tool and whether two kinds agree (reading only).  ``skill fixture-run SKILL --endpoint ENDPOINT_ID --reason TEXT [--fixture NAME] [--timeout SECONDS]`` runs them against the
  configured agent tool in a throwaway root, judged only by the controller's own verification, and appends the outcome as evidence (``skill_fixtures``).  That is a live use of the agent runtime and its model
  endpoint, so it works **only at this command line**, for the administrator who owns the controller's state, and never over the network.  Evidence changes no status, setting or permission.
* **A skill can be adapted for another kind of agent tool by an agent, and a person adopts the result (FC-24, D-073).**  ``skill adapt SKILL --kind KIND --project REPOSITORY`` composes a standard objective (write the
  variant under ``skill-variants/SKILL/KIND/``, change Markdown only, keep every other file identical, the source provided read-only as a reference) and plans it through the same planner as ``forgecommand run``,
  limited to exactly that folder; it shows the plan and asks y/N before anything starts.  It is asked of the **running controller** through its local control socket in two steps (prepare: the plan, the scope and a digest; commit: that
  digest), with ``--plan`` and ``--confirm DIGEST`` as for every change here; with no controller running it plans in its own process under the controller lock (``skill_adapt``).  ``--show-objective`` prints the objective and
  scope, which a person can also give the dashboard.  The task then goes through the usual verification and a person's approval.  ``skill adopt-variant SKILL --kind KIND --task TASK`` is a person's separate decision
  (``skills.adopt_variant``) and ``skill revoke-variant SKILL VARIANT-ID`` withdraws one (``skills.revoke_variant``); both are confirmed like every change here.  ``skill variants [SKILL]`` lists them with their
  status.  A variant grants nothing.
* **Security-assessment connections (FC-27.1, D-076).**  ``assessments list|inspect|add|edit|enable|disable|remove|probe`` manage the setting ``security.assessment_connections`` through the four
  ``assessments.*`` intents (``assessment_intents``), confirmed like every change here.  They are the workstation's, an administrator's: an entry always names a stored key.  ``assessments probe`` is read-only
  (it lists the service's targets and scanners, never starts a run) and keeps an audit row.  A profile's options are read from a small JSON file (``--profile NAME=FILE``).
  FC-27.2 (D-077) adds ``assessments runs [--task T]`` (the steps confirmed plans carry and where each stands; reading only) and a person's two decisions about a step that ended without a result:
  ``assessments retry TASK STEP``, ``assessments waive TASK STEP --reason TEXT`` and ``assessments stop TASK STEP [--reason TEXT]`` (FC-37.15e: asks the service to stop the step's run) (``assessment_step_command``; confirmed by the same rule, run beside a live controller because each is one intent).
* **Agents can propose a new skill, and a person promotes it (FC-25, D-075).**  ``skill suggest [--project P] [--since 30d] [--min 3]`` reads the controller's own records (never request texts, no model) and
  names work that repeats: a repeated check is a procedure for the project's repository, a repeated objective is guidance an instruction package could hold, and a registered skill that already covers it is
  named instead (``skill_suggestions``).  ``skill draft --id NEW-SKILL-ID --project REPOSITORY [--from SUGGESTION]`` asks an agent to draft a candidate instruction package through the same two-step route as
  ``skill adapt``, limited to exactly ``skill-candidates/NEW-SKILL-ID/``.  ``skill adopt-candidate NEW-SKILL-ID --task TASK`` is a person's separate decision (``skills.adopt_candidate``): it registers the
  candidate as a skill that is not enabled and not assigned, declares no programs or tools and grants nothing.  ``skill enable`` of an agent-created skill needs a current passing fixture run, or an
  administrator's ``--override-reason``.
* Registering, enabling or assigning does not itself start a server or load anything.  The controller places every allowed, enabled skill in each new attempt and offers an allowed, enabled connection to a step's agent through its gateway.  Only ``mcp probe`` contacts an address or reads a key's value, and only through the controller's intent.  Registering is recording, not permission.
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import assessment_connections as assessments_module
from . import skill_assignments as assignments_module
from . import skill_commands as commands_module
from . import skill_store as store_module
from . import skill_variants as variants_module
from .errors import ConductorError
from .render import terminal_safe
from .settings_store import SettingsStore

DIGEST = re.compile(r"^[0-9a-f]{64}$")
EXCERPT_LINES = 8
EXCERPT_LINE_CHARS = 120
EXCERPT_CHARS = 600


@dataclass(frozen=True)
class Group:
    command: str          # the first word of the command
    noun: str             # how a message names one entry
    code: str             # the stem of the error codes
    intents: str          # the stem of the intent names


SKILL = Group("skill", "skill", "SKILL", "skills")
MCP = Group("mcp", "tool-server connection", "MCP", "mcp")
ASSESSMENTS = Group("assessments", "assessment connection", "ASSESSMENTS", "assessments")      # FC-27.1 (D-076): the security-assessment connections


# ================================================================================================================ the parser
def split_program(tokens: list[str]) -> tuple[list[str], list[str] | None]:
    """For ``mcp add|edit ... -- program arguments``: the tokens before the first ``--`` and the program's argument list after it, or the tokens unchanged and ``None`` for any other command.
    Done before parsing so that no word of the program is ever read as an option (``--json``, ``--plan``) and the options may stand anywhere before the double dash."""
    if "--" not in tokens:
        return tokens, None
    words: list[str] = []
    index = 0
    while index < len(tokens) and len(words) < 2 and tokens[index] != "--":
        if tokens[index] == "--root":
            index += 2
            continue
        if not tokens[index].startswith("-"):
            words.append(tokens[index])
        index += 1
    if words != ["mcp", "add"] and words != ["mcp", "edit"]:
        return tokens, None
    cut = tokens.index("--")
    return tokens[:cut], tokens[cut + 1:]


def _once(parser: argparse.ArgumentParser) -> None:
    """``--plan`` and ``--confirm``: how a change is confirmed without a person at a terminal."""
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--plan", action="store_true", help="show what the change would do and the digest that confirms it, then stop; nothing in the registry changes")
    choice.add_argument("--confirm", metavar="DIGEST", help="apply a plan without asking: the digest `--plan` printed; refused if the registry or the command is not what the plan described")


def _assignment(parser: argparse.ArgumentParser, *, deny: bool) -> None:
    parser.add_argument("--to", required=True, metavar="TARGET", help="who it is for: deployment, project:REPOSITORY, role:NAME, account:ACCOUNT-ID or agent:CONNECTION-ID")
    if deny:
        parser.add_argument("--deny", action="store_true", help="deny it for that target instead of allowing it (a deny wins over any allow)")
    _once(parser)


def add_parser(sub: Any) -> None:
    skill = sub.add_parser("skill", help="the skills (instruction packages) agents may later be given: list, add, edit, enable, disable, remove, assign, unassign, validate, effective, approve-command, revoke-command, commands, fixtures, fixture-run, adapt, variants, adopt-variant, revoke-variant, suggest, draft, adopt-candidate, offers, add-starter (registering and assigning grant no permission; approve-command lets agents run one script; a variant or a promoted candidate grants nothing)")
    skill_sub = skill.add_subparsers(dest="skill_command", required=True)
    skill_sub.add_parser("list", help="list the registered skills, what each is and its status")
    inspect = skill_sub.add_parser("inspect", help="show one skill: its entry, its assignments, its package files and sizes, the first lines of its SKILL.md and its latest checks")
    inspect.add_argument("entry_id", metavar="id")
    effective = skill_sub.add_parser("effective", help="show which skills and tool-server connections would be effective for a project (and optionally a role, an account and an agent connection), and why")
    effective.add_argument("--project", required=True, metavar="REPOSITORY", help="a registered repository (forgecommand repo list)")
    effective.add_argument("--role", metavar="NAME", help="the role of the step, for example reviewer")
    effective.add_argument("--account", metavar="ACCOUNT-ID", help="an account id (forgecommand account list)")
    effective.add_argument("--agent", metavar="CONNECTION-ID", help="a model connection id (forgecommand models list)")
    add = skill_sub.add_parser("add", help="register a skill from a folder that holds a SKILL.md; it starts as registered, not enabled")
    add.add_argument("folder", help="the skill's folder: plain UTF-8 text files with a SKILL.md at its root (no links, no secrets)")
    add.add_argument("--id", dest="entry_id", required=True, help="a short name for it: lowercase letters, digits and hyphens, for example example-skill")
    add.add_argument("--name", required=True, help="what people call it")
    add.add_argument("--version", help="the skill's own version label, if it has one")
    add.add_argument("--scope", default="deployment", help="deployment (the default) or project:REPOSITORY for one registered repository (forgecommand repo list)")
    _lists(add)
    origin = add.add_mutually_exclusive_group()
    origin.add_argument("--provenance-file", metavar="NAME", help="where it came from, as a file name (the default is the folder's name)")
    origin.add_argument("--provenance-url", metavar="URL", help="where it came from, as a web address (only recorded, never fetched)")
    origin.add_argument("--provenance-request", metavar="REQUEST", help="the request it was written for")
    _once(add)
    edit = skill_sub.add_parser("edit", help="change a skill: its name, version, package or what it declares (status changes only with enable or disable)")
    edit.add_argument("entry_id", metavar="id")
    edit.add_argument("--name", help="a new name for the skill")
    edit.add_argument("--version", help="a new version label, or none to clear it")
    edit.add_argument("--package", metavar="FOLDER", help="replace the package with this folder (a skill that is enabled must be disabled first)")
    _lists(edit)
    _once(edit)
    for verb, words in (("enable", "record the decision to use a skill (each allowed, enabled skill is placed in every new attempt)"), ("disable", "record the decision not to use a skill"),
                        ("remove", "delete a skill's registry entry (its stored package files stay in the store)")):
        item = skill_sub.add_parser(verb, help=words)
        item.add_argument("entry_id", metavar="id")
        if verb == "enable":
            item.add_argument("--override-reason", metavar="TEXT", help="an administrator's recorded reason (10 to 300 characters) to enable an agent-created skill that has no current passing fixture run; "
                                                                        "kept in the audit trail and the settings history")
        _once(item)
    approve = skill_sub.add_parser("approve-command", help="let agents run one script of a skill, inside the networkless command sandbox, with the argument shapes you give (this command line only; shows the plan and asks y/N)")
    approve.add_argument("entry_id", metavar="skill", help="the skill's id (forgecommand skill list)")
    approve.add_argument("asset", metavar="script", help="the script's path inside the skill's package, for example scripts/summarize.py (UTF-8 Python source)")
    approve.add_argument("--args", dest="argument_templates", required=True, metavar="JSON",
                         help="the argument shapes an agent may use: a JSON list of 1 to 8 lists, each element a literal or {path} (one relative path inside the working copy). "
                              "Example: '[[\"{path}\"], [\"--quick\", \"{path}\"]]'. An empty list [] inside means a run with no arguments")
    approve.add_argument("--note", help="why this was approved (at most 200 characters, kept with the approval; never a secret)")
    _once(approve)
    revoke = skill_sub.add_parser("revoke-command", help="withdraw an approval to run a script (it applies to the next command request, including in a step that is already running; a command already running is not interrupted)")
    revoke.add_argument("entry_id", metavar="skill")
    revoke.add_argument("approval", metavar="approval-id", help="the 16-character id that `forgecommand skill commands` shows")
    _once(revoke)
    adapt = skill_sub.add_parser("adapt", help="ask an agent to adapt a skill for one kind of agent tool, as a derived variant: composes the objective, plans it limited to skill-variants/SKILL/KIND/, and starts nothing until you confirm "
                                           "the plan (this command line only; the work is then verified and approved like any other, and nothing is a variant until `skill adopt-variant`)")
    adapt.add_argument("entry_id", metavar="skill", help="the skill's id (forgecommand skill list); it must be allowed for the project, so the agent is given it as a read-only reference")
    adapt.add_argument("--kind", required=True, metavar="KIND", help="the kind of agent tool to adapt it for (forgecommand skill inspect lists the kinds and their format adapters)")
    adapt.add_argument("--project", required=True, metavar="REPOSITORY", help="the registered repository the work is done in (forgecommand repo list)")
    adapt.add_argument("--note", help="an extra instruction for the agent, in a few words (at most 200 characters; never a secret)")
    adapt.add_argument("--check", action="append", default=[], metavar="COMMAND", help="a deterministic check the work must pass (repeatable); the plan's own checks apply as usual")
    adapt.add_argument("--show-objective", action="store_true", help="only print the objective and the write scope this command would give the planner; nothing is planned or changed")
    _once(adapt)
    listing_variants = skill_sub.add_parser("variants", help="list the adopted variants (all, or one skill's) with their status, key, short digests, task, request and who adopted them; reading only")
    listing_variants.add_argument("entry_id", metavar="skill", nargs="?", help="only this skill's variants")
    adopt = skill_sub.add_parser("adopt-variant", help="adopt the variant an approved task wrote under skill-variants/SKILL/KIND/ (a person's separate decision: shows the plan and asks y/N; the files are read from the approved commit)")
    adopt.add_argument("entry_id", metavar="skill")
    adopt.add_argument("--kind", required=True, metavar="KIND", help="the kind of agent tool the variant is for")
    adopt.add_argument("--task", required=True, metavar="TASK", help="the approved task that wrote it (forgecommand task list)")
    adopt.add_argument("--note", help="why it was adopted (at most 200 characters, kept with the variant; never a secret)")
    _once(adopt)
    revoke_variant = skill_sub.add_parser("revoke-variant", help="withdraw an adopted variant (steps for that kind are given the format adapter's output again; the package stays in the store)")
    revoke_variant.add_argument("entry_id", metavar="skill")
    revoke_variant.add_argument("variant_id", metavar="variant-id", help="the 16-character id that `forgecommand skill variants` shows")
    _once(revoke_variant)
    suggest = skill_sub.add_parser("suggest", help="suggest skills for work that repeats (reading only, no model): the same check in several tasks is a procedure for the project's repository, the same objective is guidance "
                                                   "an instruction package could hold, and a registered skill that already covers it is named; shows no objective text")
    suggest.add_argument("--project", metavar="REPOSITORY", help="only suggestions that involve this project (forgecommand repo list)")
    suggest.add_argument("--since", metavar="WINDOW", help="how far back to look, in days: 30d (the default) up to 90d")
    suggest.add_argument("--min", type=int, metavar="N", help="the fewest repeats that make a suggestion, 2 to 20 (the default is 3)")
    draft = skill_sub.add_parser("draft", help="ask an agent to draft a candidate instruction package for a new skill: composes the objective, plans it limited to skill-candidates/ID/, shows the plan and asks y/N "
                                               "(this command line only; the work is then verified and approved like any other, and nothing is a skill until `skill adopt-candidate`)")
    draft.add_argument("--id", dest="entry_id", required=True, metavar="NEW-SKILL-ID", help="the new skill's id: lowercase letters, digits and hyphens; it must not be registered yet")
    draft.add_argument("--project", required=True, metavar="REPOSITORY", help="the registered repository the work is done in (forgecommand repo list)")
    draft.add_argument("--from", dest="from_suggestion", metavar="SUGGESTION", help="the 16-character id of a suggestion this answers (forgecommand skill suggest); only its kind and key digest go into the objective")
    draft.add_argument("--note", help="an extra instruction for the agent, in a few words (at most 200 characters; never a secret)")
    draft.add_argument("--check", action="append", default=[], metavar="COMMAND", help="a deterministic check the work must pass (repeatable); the plan's own checks apply as usual")
    draft.add_argument("--show-objective", action="store_true", help="only print the objective and the write scope this command would give the planner; nothing is planned or changed")
    _once(draft)
    adopt_candidate = skill_sub.add_parser("adopt-candidate", help="promote the candidate an approved task wrote under skill-candidates/ID/ into the registry (a person's separate decision: shows the plan and asks y/N; "
                                                                    "the files are read from the approved commit; it registers the skill only: not enabled, not assigned, no programs or tools)")
    adopt_candidate.add_argument("entry_id", metavar="skill", help="the new skill's id, as drafted")
    adopt_candidate.add_argument("--task", required=True, metavar="TASK", help="the approved task that wrote it (forgecommand task list)")
    adopt_candidate.add_argument("--name", help="what people call it (the default is the name in the candidate's SKILL.md)")
    adopt_candidate.add_argument("--note", help="why it was promoted (at most 200 characters, never a secret)")
    _once(adopt_candidate)
    skill_sub.add_parser("offers", help="list the starter skills ForgeCommand ships, with what each is and whether it is already turned on (reading only; turn one on with add-starter)")
    add_starter = skill_sub.add_parser("add-starter", help="turn on a starter skill ForgeCommand ships (an administrator's decision: shows the plan and asks y/N; it stores the shipped package, registers it enabled and "
                                                            "allows it for --target; it grants no permission and changes no sandbox or tool policy)")
    add_starter.add_argument("entry_id", metavar="starter", help="the starter skill's id, as `forgecommand skill offers` lists it")
    add_starter.add_argument("--target", required=True, metavar="WHO", help="who gets it, with no default: deployment (every agent task) or project:REPOSITORY (one registered repository)")
    _once(add_starter)
    listing = skill_sub.add_parser("commands", help="list the approved script commands (all, or one skill's) with their status, ids, scripts, short digests and argument shapes; reading only")
    listing.add_argument("entry_id", metavar="skill", nargs="?", help="only this skill's approvals")
    fixtures = skill_sub.add_parser("fixtures", help="list a skill's behavioral fixtures, their latest results for each kind of agent tool, whether the evidence still verifies, and whether two kinds agree; reading only")
    fixtures.add_argument("entry_id", metavar="skill", help="the skill's id (forgecommand skill list)")
    fixture_run = skill_sub.add_parser("fixture-run", help="run a skill's fixture(s) against the configured agent tool in a throwaway root and record the outcome as evidence (a live use of the agent runtime and model endpoint: this command line only)")
    fixture_run.add_argument("entry_id", metavar="skill", help="the skill's id (forgecommand skill list)")
    fixture_run.add_argument("--fixture", metavar="NAME", help="run only this fixture (default: every fixture of the skill, one after another)")
    fixture_run.add_argument("--endpoint", required=True, metavar="ENDPOINT_ID", help="the configured model endpoint the agent works against (forgecommand models list)")
    fixture_run.add_argument("--reason", required=True, help="why this check is run, in a few words (kept in the audit record)")
    fixture_run.add_argument("--timeout", type=int, metavar="SECONDS", help="how long the agent may work on one fixture: 60 to 3600 (default 900)")
    validate = skill_sub.add_parser("validate", help="check a skill's package against each agent tool the controller uses and keep the result (format, programs, tools, platform, secrets); changes no setting or status")
    validate.add_argument("entry_id", metavar="id")
    _once(validate)
    for verb, words, deny in (("assign", "allow a skill for a deployment, project, role, account or agent connection (or deny it with --deny); each allowed, enabled skill is placed in every new attempt", True),
                              ("unassign", "take an assignment of a skill away", False)):
        item = skill_sub.add_parser(verb, help=words)
        item.add_argument("entry_id", metavar="id")
        _assignment(item, deny=deny)

    mcp = sub.add_parser("mcp", help="the tool servers agents may later be given: list, add, edit, enable, disable, remove, assign, unassign, probe, accept-tools, mark-read-only (registering and assigning start and contact nothing; probe asks the server which tools it lists)")
    mcp_sub = mcp.add_subparsers(dest="mcp_command", required=True)
    mcp_sub.add_parser("list", help="list the registered tool-server connections")
    show = mcp_sub.add_parser("inspect", help="show one connection: where it is, which stored key it names, its status and its health (from the kept checks; nothing is contacted)")
    show.add_argument("entry_id", metavar="id")
    madd = mcp_sub.add_parser("add", help="register a tool-server connection: an address (external-http) or a program the controller would start (managed-stdio: after the options, -- then the program and its arguments)")
    madd.add_argument("--id", dest="entry_id", required=True, help="a short name for it: lowercase letters, digits and hyphens, for example tools-one")
    madd.add_argument("--name", required=True, help="what people call it")
    madd.add_argument("--kind", required=True, choices=list(store_module.MCP_KINDS), help="external-http (reached at a web address) or managed-stdio (started by the controller from an argument list)")
    madd.add_argument("--url", help="for external-http: the http or https address, without a user name, password or credential (example: https://tools.example.test/mcp)")
    madd.add_argument("--key", help="the name of a stored key to use (forgecommand secrets list); only its name is recorded")
    madd.add_argument("--scope", default="deployment", help="deployment (the default) or project:REPOSITORY for one registered repository")
    madd.set_defaults(argv=[])          # (the program and its arguments come after a double dash: see split_program)
    _once(madd)
    medit = mcp_sub.add_parser("edit", help="change a connection: its name, address, key or program (after the options, -- then a new program and its arguments); status changes only with enable or disable")
    medit.add_argument("entry_id", metavar="id")
    medit.add_argument("--name", help="a new name for the connection")
    medit.add_argument("--url", help="a new address (external-http)")
    medit.add_argument("--key", help="another stored key, or none to take the key off")
    medit.set_defaults(argv=[])
    _once(medit)
    for verb, words in (("enable", "record the decision to use a connection (an enabled connection that is assigned to a step is offered to that step's agent through the controller's gateway)"), ("disable", "record the decision not to use a connection"),
                        ("remove", "delete a connection's registry entry")):
        item = mcp_sub.add_parser(verb, help=words)
        item.add_argument("entry_id", metavar="id")
        _once(item)
    probe = mcp_sub.add_parser("probe", help="ask an address-reached connection which tools it lists and keep the result as its health (initialize and tools/list only; never calls a tool; a cloud address needs the cloud policy to allow it)")
    probe.add_argument("entry_id", metavar="id")
    _once(probe)
    accept = mcp_sub.add_parser("accept-tools", help="declare the tools the latest successful probe found (names only, they grant nothing), so a later change in the server's tool list is reported")
    accept.add_argument("entry_id", metavar="id")
    _once(accept)
    mark = mcp_sub.add_parser("mark-read-only", help="an administrator's statement of which accepted tools only read (--tool NAME, repeated; --none clears every mark); the controller cannot check it, and after it agents whose step is assigned the connection can call these tools through the controller's gateway")
    mark.add_argument("entry_id", metavar="id")
    mark.add_argument("--tool", action="append", default=[], metavar="NAME", help="an accepted tool that only reads; give it once for each tool (the marks are replaced by exactly these)")
    mark.add_argument("--none", action="store_true", help="clear every mark of the connection")
    _once(mark)
    for verb, words, deny in (("assign", "allow a connection for a deployment, project, role, account or agent connection (or deny it with --deny); an enabled, allowed connection is offered to the agent of each step it is assigned to, through the controller's gateway", True),
                              ("unassign", "take an assignment of a connection away", False)):
        item = mcp_sub.add_parser(verb, help=words)
        item.add_argument("entry_id", metavar="id")
        _assignment(item, deny=deny)

    assess = sub.add_parser("assessments", help="the security-assessment services the controller may call (for example a vulnerability scanner): list, inspect, add, edit, enable, disable, remove, probe (registering starts and contacts nothing; "
                                                "probe only reads the service's targets and scanners and never starts a run), and the steps confirmed plans carry: runs (where each stands), retry, waive and stop (a person's decisions about a step that ended without a result)")
    assess_sub = assess.add_subparsers(dest="assessments_command", required=True)
    assess_sub.add_parser("list", help="list the registered assessment connections")
    show_assessment = assess_sub.add_parser("inspect", help="show one connection: its address, the stored key it names (never the key), its targets, profile names and status; nothing is contacted")
    show_assessment.add_argument("entry_id", metavar="id")
    for verb, words in (("add", "register an assessment connection: the service's API address (ending in /api), the stored key to send it, the targets it may name and at least one profile"),
                        ("edit", "change a connection: its name, address, key, targets, profiles or scope (--target and --profile replace the whole list); status changes only with enable or disable")):
        item = assess_sub.add_parser(verb, help=words)
        if verb == "add":
            item.add_argument("--id", dest="entry_id", required=True, help="a short name for it: lowercase letters, digits and hyphens, for example assess-one")
            item.add_argument("--name", required=True, help="what people call it")
            item.add_argument("--url", required=True, help="the service's API base address, ending in /api (example: https://testsecurity.example.test/api)")
            item.add_argument("--key", required=True, help="the name of a stored API key bound to the address's host (forgecommand secrets list); only its name is recorded")
        else:
            item.add_argument("entry_id", metavar="id")
            item.add_argument("--name", help="a new name for the connection")
            item.add_argument("--url", help="a new address, ending in /api")
            item.add_argument("--key", help="another stored key (it must be an API key bound to the address's host)")
        item.add_argument("--target", action="append", metavar="TARGET-ID", required=verb == "add", help="a target id the service gives its targets: the only targets this connection may ever name (repeat for several)")
        item.add_argument("--profile", action="append", metavar="NAME=FILE", required=verb == "add",
                          help="a named run configuration: NAME, then a JSON file (or - for standard input, at most one) holding the run request without its target_id (at most 8 KiB; never a secret, target_id or callback_url); repeat for several")
        item.add_argument("--scope", action="append", metavar="SCOPE", help="deployment (the default) or project:REPOSITORY (repeat for several registered repositories)")
        _once(item)
    runs = assess_sub.add_parser("runs", help="list the assessment steps confirmed plans carry and where each one stands (pending, running, passed, findings, blocking, error or waived), with severity counts and a short digest "
                                              "of the report; never a finding's text, an address or a key (reading only)")
    runs.add_argument("--task", metavar="TASK-ID", help="only this task's steps (default: the newest tasks that have any)")
    for verb, words in (("retry", "start a step again after it ended without a result: a new request to the service (a new idempotency key, recorded); a person's decision, confirmed like a registry change"),
                        ("waive", "set a step aside after it ended without a result, with a reason of 10 to 300 characters: the change is no longer held for it; a person with the approve level, confirmed like a registry change"),
                        ("stop", "ask the assessment service to stop a step's run that is under way (the one request the controller makes for this; a person with the edit level, confirmed like a registry change): the step then shows as stopped at the controller's next check")):
        item = assess_sub.add_parser(verb, help=words)
        item.add_argument("task_id", metavar="TASK-ID", help="the task whose step it is (see: forgecommand assessments runs)")
        item.add_argument("position", type=int, metavar="STEP", help="which step of the task, 1 to 3, as `assessments runs` numbers them")
        if verb == "waive":
            item.add_argument("--reason", required=True, help='why the step is set aside, 10 to 300 characters (for example: "Reviewed the error; this change does not touch what the scan covers")')
        else:
            item.add_argument("--reason", help="why it is " + ("stopped" if verb == "stop" else "tried again") + " (optional, recorded)")
        _once(item)
    for verb, words in (("enable", "record the decision to use a connection (it starts and contacts nothing)"), ("disable", "record the decision not to use a connection"),
                        ("remove", "delete a connection's registry entry (nothing at the service changes)"),
                        ("probe", "ask the service which targets it lists and which scanners it offers and say which of the connection's targets are missing (read-only; never starts a run; a cloud address needs the cloud policy to allow it)")):
        item = assess_sub.add_parser(verb, help=words)
        item.add_argument("entry_id", metavar="id")
        _once(item)


def _lists(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--adapter-kind", action="append", metavar="KIND", help="an adapter kind the skill is for (repeat for several; none empties the list)")
    parser.add_argument("--tool", action="append", metavar="TOOL", help="a tool the skill says it uses: a name only, it grants nothing (repeat; none empties the list)")
    parser.add_argument("--executable", action="append", metavar="PROGRAM", help="a program the skill says it uses: a name only, it grants nothing (repeat; none empties the list)")


# ================================================================================================================ running
def run_skill(args: argparse.Namespace) -> int:
    return _run(args, SKILL)


def run_mcp(args: argparse.Namespace) -> int:
    return _run(args, MCP)


def run_assessments(args: argparse.Namespace) -> int:
    if args.assessments_command == "runs":
        from . import cli
        try:
            return _assessment_runs(args, cli)
        except cli._CliRefusal as exc:
            return cli._refuse(exc.code, exc)
        except (ConductorError, OSError, ValueError) as exc:
            return cli._refuse(cli._error_code(exc), str(exc))
    return _run(args, ASSESSMENTS)


def _assessment_runs(args: argparse.Namespace, cli: Any) -> int:
    """``assessments runs``: the steps and where each stands, read from the stored records alone (no network, no key)."""
    import types
    from . import assessment_runs
    _settings, database = _open(args, ASSESSMENTS, "runs", reading=True)
    rows = assessment_runs.runs_listing(types.SimpleNamespace(db=database, settings=_settings), args.task)
    cli.emit({"count": len(rows), "task": args.task, "steps": rows})
    return 0


def assessment_step_command(args: argparse.Namespace, controller: Any, cli: Any) -> int:
    """``assessments retry|waive|stop``: a person's decision about a step that ended without a result, confirmed like every registry change (a terminal and a yes, or ``--plan`` and then ``--confirm`` with its digest)."""
    from .intents import IntentError, IntentPreconditionFailed
    from .qualification_run import _default_ask, _yes, interactive_terminal
    verb = args.assessments_command
    intent_type = f"assessments.{verb}"
    plan_only, confirm = bool(args.plan), args.confirm
    if confirm is not None and not DIGEST.fullmatch(confirm.strip().lower()):
        raise cli._CliRefusal("ASSESSMENTS_BAD_DIGEST", "--confirm takes the digest that `forgecommand assessments " + verb + " ... --plan` printed (64 letters and digits). Nothing was changed.")
    if not plan_only and confirm is None and not interactive_terminal():
        raise cli._CliRefusal("ASSESSMENTS_NEEDS_TERMINAL", f"Deciding about an assessment step is a decision for a person at a terminal, so it needs one, or a plan digest. Nothing was changed. "
                              f"Run `forgecommand assessments {verb} ... --plan` to see the change and its digest, then run the same command with --confirm and that digest, or run it from a terminal.")
    params: dict[str, Any] = {"position": args.position, **({"reason": args.reason} if args.reason else {})}
    service, state_dir = cli._controller_intents(controller)
    try:
        service.specs[intent_type].validate(args.task_id, params)
        digest = service.precondition(intent_type, args.task_id, params)["precondition_digest"]
    except IntentError as exc:
        return cli._refuse("ASSESSMENTS_REFUSED", str(exc))
    from . import assessment_runs
    steps = [item for item in assessment_runs.runs_listing(controller, args.task_id) if item["position"] == args.position - 1]
    where = (f"step {args.position} of task {args.task_id}" + (f" ({steps[0]['connection']}/{steps[0]['profile']} against {steps[0]['target']})" if steps else ""))
    if verb == "retry":
        lines = [f"Start {where} again.", "The controller sends the service a new request under a new idempotency key (recorded), and the change waits for the new result.",
                 "Only a step that ended without a result can be tried again; nothing at the service is changed by this command itself."]
        title = f"Try {where} again"
    elif verb == "stop":
        lines = [f"Ask the assessment service to stop the run of {where}.", "No request body or project data is sent: the version check and the stop carry the run's id and the stored key, and the request is recorded before it is sent.",
                 "The step is not changed by this command. It shows as stopped at the controller's next check, and with the assessment gate on the change is then held until a person tries the step again or sets it aside."]
        title = f"Stop the run of {where}"
    else:
        lines = [f"Set aside {where}.", f"Your reason is recorded: {args.reason}",
                 "The change is no longer held for this step. It still goes on to integration and to your approval as usual, and the missing assessment stays on record."]
        title = f"Set aside {where}"
    base = {"group": "assessments", "action": verb, "id": args.task_id, "title": title, "lines": lines, "notes": []}
    if plan_only:
        cli.emit({"status": "PLAN", **base, "precondition_digest": digest})
        return cli.EXIT_CONFIRMATION_REQUIRED          # (a plan was shown and nothing changed)
    if confirm is None:
        for line in [title, *lines]:
            print(terminal_safe(line), file=sys.stderr)
        if not _yes(_default_ask("Make this change? [y/N]")):
            cli.emit({"status": "DECLINED", "message": "You did not answer yes, so nothing was changed.", "id": args.task_id})
            return 0
    else:
        digest = confirm.strip().lower()
    try:
        result = cli._submit_local(service, state_dir, intent_type, args.task_id, params, precondition=digest)
    except IntentPreconditionFailed:
        return cli._refuse("ASSESSMENTS_PLAN_STALE", "The step is not what that plan described (it has moved on since), so nothing was changed. "
                           f"Make a new plan with `forgecommand assessments {verb} ... --plan`.")
    except ConductorError as exc:
        return cli._refuse("ASSESSMENTS_REFUSED", str(exc))
    cli.emit({"status": "DONE", **base, "result": result})
    return 0


def _run(args: argparse.Namespace, group: Group) -> int:
    from . import cli
    verb = getattr(args, f"{group.command}_command")
    try:
        if group is SKILL and verb == "fixture-run":
            return _fixture_run(args, cli)
        if group is SKILL and verb == "adapt":
            return _adapt(args, cli)
        if group is SKILL and verb == "draft":
            return _adapt(args, cli, "draft")
        if verb in {"list", "inspect", "effective", "commands", "fixtures", "variants", "suggest", "offers"}:
            return _assessment_read(args, cli, verb) if group is ASSESSMENTS else _read(args, cli, group, verb)
        return _change(args, cli, group, verb)
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (store_module.SkillStoreRefused, store_module.SkillEntryInvalid) as exc:
        return cli._refuse(f"{group.code}_REFUSED", str(exc))
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


def _open(args: argparse.Namespace, group: Group, verb: str, *, reading: bool) -> tuple[Any, Any]:
    from . import jobs_cli
    settings, database, _actor = jobs_cli._open(args, group.command, verb, reading=reading)
    return settings, database


def _safe_id(value: str) -> str:
    return "(not repeated here)" if store_module.looks_secret(value) else repr(value[:60])


# ================================================================================================================ reading
def _read(args: argparse.Namespace, cli: Any, group: Group, verb: str) -> int:
    settings, database = _open(args, group, verb, reading=True)
    record = SettingsStore(database).current()
    skills = group is SKILL
    items = record.skills if skills else record.mcp_connections
    if verb == "effective":
        return _effective(args, cli, group, record, database)
    if verb == "commands":
        return _commands(args, cli, record)
    if verb == "variants":
        return _variants(args, cli, record)
    if verb == "offers":
        return _starter_offers(cli, record)
    if verb == "suggest":
        return _suggest(args, cli, settings, database, record)
    if verb == "fixtures":
        return _fixtures(args, cli, settings, database, record)
    if verb == "list":
        shown: dict[str, Any] = {"version": record.version, "readable": record.readable, "problem": record.problem, "skills" if skills else "connections": items}
        if skills:
            shown["assignments"] = {str(item["id"]): assignments_module.assignments_of(record.skill_assignments, assignments_module.subject_of("skill", str(item["id"]))) for item in items}
        if not skills:
            shown["health"] = {str(item["id"]): _health_view(database, item, detail=False) for item in items}
        cli.emit(shown)
        return 0
    found = store_module.by_id(items).get(args.entry_id)
    if found is None:
        return cli._refuse(f"{group.code}_UNKNOWN", f"There is no {group.noun} called {_safe_id(args.entry_id)}. See them with: forgecommand {group.command} list")
    assigned = assignments_module.assignments_of(record.skill_assignments, assignments_module.subject_of(group.command, args.entry_id))
    if not skills:
        cli.emit({"version": record.version, "connection": found, "assignments": assigned, "health": _health_view(database, found, detail=True)})
        return 0
    cli.emit({"version": record.version, "skill": found, "assignments": assigned, "package": _package_view(settings, found), "checks": _checks_view(database, found, settings),
              "commands": approvals_view(record, args.entry_id), "variants": variants_view(record, args.entry_id), "fixtures": _fixtures_summary(database, settings, found)})
    return 0


def _starter_offers(cli: Any, record: Any) -> int:
    """``skill offers``: each starter skill this release ships and whether it is already turned on here.  Reading only; nothing is stored."""
    from . import starter_skills
    from .registry_intents import _is_starter_entry, _starter_description
    known = store_module.by_id(record.skills)
    offers = []
    for skill_id, name, version, _pinned in starter_skills.CURRENT:
        entry = known.get(skill_id)
        try:
            summary = _starter_description(starter_skills.load(skill_id))
        except store_module.SkillStoreRefused:
            summary = ""
        state = "on" if _is_starter_entry(entry, skill_id) else "id-in-use" if entry is not None else "off"
        offers.append({"id": skill_id, "name": name, "version": version, "summary": summary, "state": state, "status": entry.get("status") if state == "on" else None})
    cli.emit({"version": record.version, "readable": record.readable, "problem": record.problem, "offers": offers})
    return 0


def _fixtures_summary(database: Any, settings: Any, entry: dict[str, Any]) -> dict[str, Any]:
    """The short fixture summary ``skill inspect`` shows (reading only): how many fixtures and problems, the newest results and the equivalence verdicts."""
    from . import skill_fixtures          # (imported here: it brings in the qualification runner, which no other read needs)
    try:
        return skill_fixtures.summary(database, settings, entry, store_module.SkillStore(settings.runtime_dir))
    except ConductorError as exc:
        return {"ok": False, "problem": str(exc)[:300]}


def _fixtures(args: argparse.Namespace, cli: Any, settings: Any, database: Any, record: Any) -> int:
    """``skill fixtures SKILL``: the fixtures, their latest results for each kind of agent tool and the equivalence line.  Reading only."""
    from . import skill_fixtures
    found = store_module.by_id(record.skills).get(args.entry_id)
    if found is None:
        return cli._refuse("SKILL_UNKNOWN", f"There is no skill called {_safe_id(args.entry_id)}. See them with: forgecommand skill list")
    cli.emit({"version": record.version, "skill": args.entry_id, **skill_fixtures.view(database, settings, found, store_module.SkillStore(settings.runtime_dir))})
    return 0


def _fixture_run(args: argparse.Namespace, cli: Any) -> int:
    """``skill fixture-run``: run a skill's fixture(s) against the configured agent tool and record the outcome (a live use of the agent runtime: the administrator, at this command line)."""
    import signal
    import threading
    from . import skill_fixtures
    from .config import Settings
    from .intents import IntentAuthenticationError, local_principal
    from .qualification_run import QualificationRefusal, Seams
    settings = Settings.from_root(cli._root(args.root))
    try:
        principal = local_principal(Path(settings.database).parent)
    except IntentAuthenticationError as exc:
        return cli._refuse("FIXTURE_NOT_ADMINISTRATOR", f"Only an administrator at the controller's own command line may run a skill fixture check, and you could not be confirmed as one: {str(exc)[:600]}")
    cli._readable_database(args, "skill fixture-run")
    request = skill_fixtures.RunRequest(root=cli._root(args.root), skill_id=args.entry_id, endpoint_id=args.endpoint, reason=args.reason, principal=principal, fixture=args.fixture,
                                        timeout=None if args.timeout is None else float(args.timeout))

    def interrupted(*_: object) -> None:
        raise KeyboardInterrupt          # (SIGTERM stops the run the way Ctrl-C does: the running case's task is canceled, never left to a detached worker)

    previous = signal.signal(signal.SIGTERM, interrupted) if threading.current_thread() is threading.main_thread() else None
    try:
        progress = cli._progress_lines()
        status, summary = skill_fixtures.execute(request) if progress is None else skill_fixtures.execute(request, Seams(on_progress=progress))
    except QualificationRefusal as exc:
        return cli._refuse(exc.code, str(exc))
    except (ConductorError, OSError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)
    cli.emit(summary)
    return 0 if status == 0 else 1


def approvals_view(record: Any, skill_id: str | None = None) -> list[dict[str, Any]]:
    """The approved script commands (all, or one skill's) as every read shows them: status, id, script, short digests and each argument shape written out.  Never a script's contents or a path on disk."""
    registered = store_module.by_id(record.skills)
    approvals = record.command_approvals if skill_id is None else commands_module.of_skill(record.command_approvals, skill_id)
    return [commands_module.view(item, registered.get(str(item["skill"]))) for item in approvals]


def _commands(args: argparse.Namespace, cli: Any, record: Any) -> int:
    """``skill commands [SKILL]``: the approvals and their status.  Reading only."""
    if args.entry_id is not None and not store_module.by_id(record.skills).get(args.entry_id) and not commands_module.of_skill(record.command_approvals, args.entry_id):
        return cli._refuse("SKILL_UNKNOWN", f"There is no skill called {_safe_id(args.entry_id)}. See them with: forgecommand skill list")
    shown = approvals_view(record, args.entry_id)
    cli.emit({"version": record.version, "readable": record.readable, "problem": record.problem, "approvals": shown,
              "note": "An approval lets an agent run one exact script only while its status is active and its skill is allowed for the step; a stale approval is never applied."})
    return 0


def variants_view(record: Any, skill_id: str | None = None) -> list[dict[str, Any]]:
    """The adopted variants (all, or one skill's) as every read shows them: status, id, key, short digests, task, request and who adopted them.  Never a file's contents or a path on disk."""
    from . import skill_adapters          # (imported here: it brings in the agent runtime, which no other read needs)
    registered = store_module.by_id(record.skills)
    items = record.variants if skill_id is None else variants_module.of_skill(record.variants, skill_id)
    rows = []
    for item in items:
        try:
            adapter = skill_adapters.for_kind(str(item["adapter_kind"]))
            now: tuple[str, int] | None = (adapter.id, adapter.version)
        except skill_adapters.NoAdapter:
            now = None
        rows.append(variants_module.view(item, registered.get(str(item["skill"])), now))
    return rows


def _variants(args: argparse.Namespace, cli: Any, record: Any) -> int:
    """``skill variants [SKILL]``: the variants and their status.  Reading only."""
    if args.entry_id is not None and not store_module.by_id(record.skills).get(args.entry_id) and not variants_module.of_skill(record.variants, args.entry_id):
        return cli._refuse("SKILL_UNKNOWN", f"There is no skill called {_safe_id(args.entry_id)}. See them with: forgecommand skill list")
    cli.emit({"version": record.version, "readable": record.readable, "problem": record.problem, "variants": variants_view(record, args.entry_id),
              "note": "A variant is placed for a step only while its status is active and its skill is allowed for the step; a stale variant is kept and never placed. A variant grants nothing."})
    return 0


def _suggest(args: argparse.Namespace, cli: Any, settings: Any, database: Any, record: Any) -> int:
    """``skill suggest [--project P] [--since 30d] [--min 3]``: work that repeats and the right kind of result for it.  Reading only: no model, no request text, nothing created.  The person at this
    machine sees every project, so every suggestion and its key are shown (a reader of the dashboard or another surface would see less: ``skill_suggestions``)."""
    from . import skill_suggestions, visibility
    if args.project is not None and not database.query("SELECT 1 FROM repositories WHERE repository_id=?", (args.project,)):
        return cli._refuse("SKILL_UNKNOWN", f"The project {_safe_id(args.project)} is not a registered repository. See them with: forgecommand repo list")
    texts = skill_suggestions.registry_texts(record.skills, store_module.SkillStore(settings.runtime_dir))
    try:
        answer = skill_suggestions.for_reader(database, visibility.FULL, texts, since=args.since, minimum=args.min, project=args.project)
    except skill_suggestions.SuggestionsInvalid as exc:
        return cli._refuse("SKILL_REFUSED", str(exc))
    cli.emit({**answer, "count": len(answer["suggestions"]), **({} if answer["suggestions"] else {"message": "No work repeated often enough in this window to suggest anything. Try --since 90d or a smaller --min."})})
    return 0


def _adapt_service(args: argparse.Namespace, cli: Any, verb: str = "skill adapt") -> tuple[Any, Any, Any]:
    """``(controller, run service, lock)`` for planning, the way ``forgecommand run`` takes them: the controller lock is won first and refused plainly while another process (normally ``serve``) holds it."""
    from .controller import Controller
    from .run import RunService
    lock = cli._acquire_command_lock(args, verb)
    try:
        controller = Controller.from_root(cli._root(args.root))
        return controller, RunService(controller), lock
    except BaseException:
        lock.release()
        raise


def plan_started(status: Any) -> bool:
    """Whether a confirmed skill plan was accepted: PLANNED, or a HIGH plan that was confirmed and not dispatched yet (ECO-D-253; the deprecated
    name HUMAN_PLAN_APPROVAL_REQUIRED counts too)."""
    from .run import PLAN_CONFIRMED_NOT_DISPATCHED_NAMES
    return status == "PLANNED" or status in PLAN_CONFIRMED_NOT_DISPATCHED_NAMES


def _adapt_in_controller(state_dir: Path, cli: Any, body: dict[str, Any]) -> dict[str, Any] | None:
    """One step of ``skill adapt`` asked of the running controller through its control socket (the same local-only route ``sign-in oidc test`` uses), or ``None`` when no controller of this user is running.  A
    refusal by the controller is a plain refusal here."""
    import http.client
    import socket as _socket
    from .service import SKILL_ADAPT_PATH, read_control_socket_record
    path = read_control_socket_record(state_dir)
    if path is None:
        return None

    class Connection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            self.sock.settimeout(900)           # (planning can take minutes)
            self.sock.connect(path)
    connection = Connection("localhost", timeout=900)
    try:
        data = json.dumps(body).encode("utf-8")
        connection.request("POST", SKILL_ADAPT_PATH, body=data, headers={"Content-Type": "application/json", "Content-Length": str(len(data))})
        response = connection.getresponse()
        answer = json.loads(response.read().decode("utf-8"))
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        connection.close()
    if response.status != 200 or not isinstance(answer, dict) or "status" not in answer:
        raise cli._CliRefusal("SKILL_REFUSED", str(answer.get("message", "The running controller refused the request.") if isinstance(answer, dict) else "The running controller did not answer in words."))
    return answer


def _adapt(args: argparse.Namespace, cli: Any, purpose: str = "adapt") -> int:
    """``skill adapt`` and ``skill draft``: compose the standard objective, plan it limited to the one folder, show the plan and start it only when a person says yes.  A deployment runs ``serve``, so the work
    is asked of the running controller (prepare, then commit with the digest; ``--plan`` and ``--confirm DIGEST`` as for every change here); when no controller runs, the command plans in its own process
    under the controller lock.  Nothing is a variant (or a skill) afterwards: the work is verified and approved like any other, and ``skill adopt-variant`` (or ``skill adopt-candidate``) is the person's
    separate decision."""
    from . import skill_adapt, work_plans
    from .qualification_run import _default_ask, _yes, interactive_terminal
    draft = purpose == skill_adapt.DRAFT
    plan_only, confirm = bool(args.plan), args.confirm
    ask = skill_adapt.Ask(purpose, args.entry_id, None if draft else args.kind, args.project, args.note, getattr(args, "from_suggestion", None) if draft else None)
    skill_id, project, verb = ask.skill, ask.project, ("skill draft" if draft else "skill adapt")
    if confirm is not None and not DIGEST.fullmatch(confirm.strip().lower()):
        raise cli._CliRefusal("SKILL_BAD_DIGEST", f"--confirm takes the digest that `{ask.command} --plan` printed (64 letters and digits). Nothing was started.")
    settings, database = _open(args, SKILL, "draft" if draft else "adapt", reading=True)
    record = SettingsStore(database).current()
    if not record.readable:
        return cli._refuse("SKILL_REFUSED", f"The stored settings cannot be read safely ({record.problem}), so nothing can be planned. Check them with: forgecommand settings show")
    refused = ask.refusal(database, record)
    if refused is not None:
        return cli._refuse("SKILL_REFUSED", refused)
    prompt, scope = ask.prompt(database, record), ask.write_scope
    if args.show_objective:
        cli.emit({"status": "OBJECTIVE", "skill": skill_id, "kind": ask.kind, "project": project, "objective": prompt, "write_scope": [scope], "next": f"Nothing was planned. To plan it: {ask.command}"})
        return 0
    if not plan_only and confirm is None and not interactive_terminal():
        what = "draft a new skill" if draft else "adapt a skill"
        raise cli._CliRefusal("SKILL_NEEDS_TERMINAL", f"Asking an agent to {what} is a decision for a person at a terminal: the plan is shown and nothing starts until you answer yes. Nothing was planned. "
                                                      f"Run it from a terminal, or run `{ask.command} --plan` to see the plan and its digest and then the same command "
                                                      f"with --confirm and that digest, or give the dashboard the objective that `--show-objective` prints.")
    state_dir = Path(settings.database).parent
    base = {"skill": skill_id, "kind": ask.kind, "project": project, "note": args.note, "checks": list(args.check or []), **({"purpose": purpose, "suggestion": ask.suggestion} if draft else {})}
    if confirm is not None:
        answer = _adapt_in_controller(state_dir, cli, {**base, "action": "commit", "digest": confirm.strip().lower()})
        if answer is None:
            raise cli._CliRefusal("SKILL_REFUSED", "No controller is running, and a plan is held only by the controller that made it, so there is nothing to start with that digest. Nothing was started. "
                                                    f"Plan it again with: {ask.command}")
        cli.emit({**answer, "next": [ask.next_step]})
        return 0 if plan_started(answer.get("status")) else 1
    held = _adapt_in_controller(state_dir, cli, {**base, "action": "prepare"})
    if held is not None:
        if held.get("status") != "PLAN":
            cli.emit(held.get("outcome") or held)
            return 1
        for line in ask.lines(held["plan"]):
            print(terminal_safe(line), file=sys.stderr)
        if plan_only:
            cli.emit({"status": "PLAN", "group": "skill", "action": purpose, "id": skill_id, "skill": skill_id, "kind": ask.kind, "project": project, "write_scope": held["write_scope"], "plan": held["plan"],
                      "precondition_digest": held["digest"], "next": f"To start it: {ask.command} --confirm {held['digest']}"})
            return cli.EXIT_CONFIRMATION_REQUIRED          # (a plan was shown and nothing changed)
        if not _yes(_default_ask("Start this plan? [y/N]")):
            cli.emit({"status": "DECLINED", "message": "You did not answer yes, so nothing was started."})
            return 0
        answer = _adapt_in_controller(state_dir, cli, {**base, "action": "commit", "digest": held["digest"]})
        if answer is None:
            raise cli._CliRefusal("SKILL_REFUSED", "The controller stopped answering, so nothing was started. Plan it again.")
        cli.emit({**answer, "next": [ask.next_step]})
        return 0 if plan_started(answer.get("status")) else 1
    if plan_only:
        raise cli._CliRefusal("SKILL_REFUSED", "No controller is running, and a plan is held only by a running controller, so there is no digest to give. Nothing was planned. "
                                                f"Run `{ask.command}` from a terminal instead: it plans and asks yes or no in one command.")
    controller, runner, lock = _adapt_service(args, cli, verb) if draft else _adapt_service(args, cli)
    try:
        outcome = runner.prepare(prompt, cwd=Path.cwd(), repository=project, scopes=[scope], checks=list(args.check or []), risk=skill_adapt.RISK, check_gate=True)
        if outcome.prepared is None:
            cli.emit(outcome.body)
            return 1
        shown = work_plans.plan_view(outcome.prepared, request=prompt, repository_id=project, risk=skill_adapt.RISK, rollout_mode=controller.settings.rollout_mode)
        outside = ask.outside(shown)
        if outside:
            cli.emit({"status": "BLOCKED", "reason": f"The plan lets a step write outside {ask.folder}/ ({', '.join(outside[:3])}), so it was not started. Nothing was planned."})
            return 1
        for line in ask.lines(shown):
            print(terminal_safe(line), file=sys.stderr)
        if not _yes(_default_ask("Start this plan? [y/N]")):
            cli.emit({"status": "DECLINED", "message": "You did not answer yes, so nothing was started."})
            return 0
        from .intents import recorded_local_actor
        result = runner.commit(outcome.prepared, actor=recorded_local_actor(Path(controller.settings.database).parent))
        cli.emit({**result.body, "skill": skill_id, "kind": ask.kind, "write_scope": [scope], "next": [ask.next_step]})
        return 0 if plan_started(result.status) else 1
    finally:
        lock.release()


def _health_view(database: Any, entry: dict[str, Any], *, detail: bool) -> dict[str, Any]:
    """A connection's health from the kept checks (reading only; nothing is contacted).  ``detail`` adds the newest few checks."""
    from . import mcp_probe
    results = mcp_probe.ProbeResults(database)
    view = mcp_probe.health_view(entry, results)
    if not detail:
        return {key: value for key, value in view.items() if key not in ("tools", "tools_shown")}
    try:
        history = [{key: row[key] for key in ("sequence_id", "probed_at", "probed_by", "outcome", "words", "tool_count")} for row in results.recent(str(entry["id"]), 5)] if entry.get("kind") in ("external-http", "managed-stdio") else []
    except ConductorError:
        history = []
    except Exception:       # noqa: BLE001 - a file without the table has no history to show
        history = []
    return {**view, "history": history}


def _checks_view(database: Any, entry: dict[str, Any], settings: Any = None) -> dict[str, Any]:
    """The latest check of the skill for each agent tool it can reach (reading only): the format adapter that prepares it (``id@version``), whether the skill is compatible with that kind (no kinds declared means any), what
    was checked, by which version of the checks, and the findings.  ``verdicts`` keeps its earlier shape (the kept checks); ``kinds`` lists every known kind of agent tool and every kind the skill declares."""
    from . import skill_adapters          # (imported here: it brings in the agent runtime, which no other command needs)
    from . import skill_lint
    declared = skill_lint.declared_kinds(entry)
    kinds = []
    for kind in sorted({*skill_lint.ADAPTER_TOOLS, *declared}):
        try:
            adapter = skill_adapters.for_kind(kind).name
        except skill_adapters.NoAdapter:
            adapter = None
        kinds.append({"adapter_kind": kind, "adapter": adapter, "compatible": not declared or kind in declared, "latest": None})
    try:
        store = store_module.SkillStore(settings.runtime_dir) if settings is not None else None
        latest = skill_lint.SkillVerdicts(database).latest_for_entry(store, entry)
    except ConductorError as exc:
        return {"ok": False, "problem": str(exc)[:300], "linter_version": skill_lint.LINTER_VERSION, "declared_adapter_kinds": declared, "kinds": kinds, "unmatched_kinds": skill_lint.unmatched_kinds(entry),
                "kinds_note": skill_lint.unmatched_note(entry), "verdicts": []}
    for item in kinds:
        newest = next((row for row in latest if row["adapter_kind"] == item["adapter_kind"]), None)
        if newest is not None and item["compatible"]:
            item["latest"] = {"verdict": newest["verdict"], "adapter_identity": newest["adapter_identity"], "linter_version": newest["linter_version"], "stale": newest["stale"],
                              "created_at": newest["created_at"]}
    return {"ok": True, "linter_version": skill_lint.LINTER_VERSION, "declared_adapter_kinds": declared, "kinds": kinds, "unmatched_kinds": skill_lint.unmatched_kinds(entry),
            "kinds_note": skill_lint.unmatched_note(entry),
            "verdicts": [{key: item[key] for key in ("adapter_kind", "adapter_identity", "verdict", "findings", "linter_version", "stale", "created_at")} for item in latest]}


def _effective(args: argparse.Namespace, cli: Any, group: Group, record: Any, database: Any) -> int:
    """``skill effective``: what the pure resolver says for this context, every skill and tool-server connection with allowed or not allowed and the reason.  Reading only."""
    if not record.readable:
        return cli._refuse(f"{group.code}_REFUSED", f"The stored settings cannot be read safely ({record.problem}), so nothing is effective. Check them with: forgecommand settings show")
    context = {"project": args.project, "role": args.role, "account": args.account, "agent": args.agent}
    for name, value in context.items():
        if value is not None and not assignments_module.TARGET.fullmatch(f"{name}:{value}"):
            return cli._refuse(f"{group.code}_REFUSED", f"The {name} {_safe_id(value)} is not allowed. {assignments_module.TARGET_EXAMPLE} Nothing was shown.")
    missing = None
    if not database.query("SELECT 1 FROM repositories WHERE repository_id=?", (args.project,)):
        missing = f"The project {_safe_id(args.project)} is not a registered repository. See them with: forgecommand repo list"
    elif args.account is not None and not database.query("SELECT 1 FROM accounts a WHERE a.account_id=? AND NOT EXISTS(SELECT 1 FROM account_removals r WHERE r.account_id=a.account_id)", (args.account,)):
        missing = f"There is no account {_safe_id(args.account)}. See them with: forgecommand account list"
    elif args.agent is not None and args.agent not in {item["id"] for item in record.connections}:
        missing = f"There is no model connection {_safe_id(args.agent)}. See them with: forgecommand models list"
    if missing is not None:
        return cli._refuse(f"{group.code}_UNKNOWN", missing)
    skills, connections = record.skills, record.mcp_connections
    names = {assignments_module.subject_of("skill", item["id"]): item["name"] for item in skills} | {assignments_module.subject_of("mcp", item["id"]): item["name"] for item in connections}
    rows = [{"subject": subject, "id": assignments_module.split_subject(subject)[1], "name": names.get(subject), "allowed": allowed, "reason": reason}
            for subject, allowed, reason in assignments_module.resolve(skills, connections, record.skill_assignments, context)]
    cli.emit({"version": record.version, "readable": True, "context": context, "skills": [row for row in rows if row["subject"].startswith("skill:")],
              "connections": [row for row in rows if row["subject"].startswith("mcp:")]})
    return 0


def _package_view(settings: Any, entry: dict[str, Any]) -> dict[str, Any]:
    """The package's files and sizes, and the first lines of its SKILL.md (bounded; nothing else is read out), or why the package cannot be shown."""
    try:
        files = store_module.SkillStore(settings.runtime_dir).read_package(entry["digest"])
    except store_module.SkillStoreRefused as exc:
        return {"ok": False, "problem": str(exc)[:500]}
    return package_excerpt(files)


def package_excerpt(files: Mapping[str, bytes]) -> dict[str, Any]:
    """The files and sizes of a package's files, and the first lines of its SKILL.md (bounded; nothing else is read out).  Shared by the command line's package view and the preview of an uploaded SKILL.md."""
    listing = [{"path": path, "bytes": len(files[path])} for path in sorted(files)]
    lines = files[store_module.REQUIRED_FILE].decode("utf-8", "replace").splitlines()[:EXCERPT_LINES]
    excerpt = [line[:EXCERPT_LINE_CHARS] for line in lines]
    if store_module.looks_secret("\n".join(excerpt)):
        excerpt = []
    while sum(len(line) for line in excerpt) > EXCERPT_CHARS:
        excerpt.pop()
    return {"ok": True, "files": listing, "total_bytes": sum(item["bytes"] for item in listing), "excerpt": excerpt}


# ================================================================================================================ changing
def _list_argument(values: list[str] | None) -> list[str] | None:
    """A repeated option as a list: not given is ``None`` (leave it), ``none`` alone empties it."""
    if values is None:
        return None
    return [] if [item.strip().lower() for item in values] == ["none"] else [item.strip() for item in values]


def _needs_terminal(group: Group, verb: str) -> Exception:
    from . import cli
    return cli._CliRefusal(f"{group.code}_NEEDS_TERMINAL",
                           f"Changing the {group.noun} registry is a decision for a person at a terminal, so it needs one, or a plan digest. Nothing was changed. "
                           f"Run `forgecommand {group.command} {verb} ... --plan` to see the change and its digest, then run the same command with --confirm and that digest, or run it from a terminal.")


def _package(settings: Any, folder: str) -> str:
    """Read a package folder (refusing links, special files, depth, size and secrets) and store it; the digest that names it."""
    return store_module.SkillStore(settings.runtime_dir).add_package(store_module.files_from_directory(folder))


def _skill_params(args: argparse.Namespace, verb: str, settings: Any) -> tuple[str, dict[str, Any]]:
    """``(intent type, params without based_on)`` for one skill command."""
    if verb == "remove":
        return "skills.remove", {}
    if verb == "validate":
        return "skills.validate", {}
    if verb == "approve-command":
        return "skills.approve_command", _approval_params(args)
    if verb == "revoke-command":
        return "skills.revoke_command", {"approval": args.approval}
    if verb == "adopt-variant":
        return "skills.adopt_variant", {"kind": args.kind, "task_id": args.task, **({"note": args.note} if args.note is not None else {})}
    if verb == "revoke-variant":
        return "skills.revoke_variant", {"variant": args.variant_id}
    if verb == "add-starter":
        return "skills.add_starter", {"target": args.target}
    if verb == "adopt-candidate":
        return "skills.adopt_candidate", {"task_id": args.task, **({"name": args.name} if args.name is not None else {}), **({"note": args.note} if args.note is not None else {})}
    if verb in {"enable", "disable"}:
        override = getattr(args, "override_reason", None) if verb == "enable" else None
        return "skills.change", {"status": "enabled" if verb == "enable" else "disabled", **({"override_reason": override} if override is not None else {})}
    if verb in {"assign", "unassign"}:
        return f"skills.{verb}", _assignment_params(args, verb)
    kinds, tools, programs = _list_argument(args.adapter_kind), _list_argument(args.tool), _list_argument(args.executable)
    if verb == "add":
        digest = _package(settings, args.folder)
        if args.provenance_url:
            provenance = {"kind": "url-recorded", "ref": args.provenance_url}
        elif args.provenance_request:
            provenance = {"kind": "agent-created", "ref": args.provenance_request}
        else:
            provenance = {"kind": "imported-file", "ref": args.provenance_file or Path(args.folder).resolve().name}
        params: dict[str, Any] = {"name": args.name, "digest": digest, "scope": args.scope, "provenance": provenance}
    else:
        params = {}
        if args.name is not None:
            params["name"] = args.name
        if args.package is not None:
            params["digest"] = _package(settings, args.package)
    if args.version is not None:
        params["version"] = "" if args.version.strip().lower() == "none" else args.version
    for name, value in (("adapter_kinds", kinds), ("declared_tools", tools), ("declared_executables", programs)):
        if value is not None:
            params[name] = value
    if verb == "edit" and not params:
        from . import cli
        raise cli._CliRefusal("SKILL_NOTHING_NAMED", "Name something to change: --name, --version, --package, --adapter-kind, --tool or --executable. Nothing was changed.")
    return ("skills.add" if verb == "add" else "skills.change"), params


def _approval_params(args: argparse.Namespace) -> dict[str, Any]:
    from . import cli
    try:
        templates = json.loads(args.argument_templates)
    except ValueError:
        raise cli._CliRefusal("SKILL_BAD_ARGS", "--args must be JSON: a list of argument shapes, each a list of words. Example: --args '[[\"{path}\"]]'. Nothing was changed.") from None
    params: dict[str, Any] = {"asset": args.asset, "arguments": templates}
    if args.note is not None:
        params["note"] = args.note
    return params


def _assignment_params(args: argparse.Namespace, verb: str) -> dict[str, Any]:
    return {"to": args.to, **({"effect": "deny" if args.deny else "allow"} if verb == "assign" else {})}


def _assessment_read(args: argparse.Namespace, cli: Any, verb: str) -> int:
    settings, database = _open(args, ASSESSMENTS, verb, reading=True)
    record = SettingsStore(database).current()
    items = record.assessment_connections
    if verb == "list":
        cli.emit({"version": record.version, "readable": record.readable, "problem": record.problem, "connections": [_assessment_summary(item) for item in items]})
        return 0
    found = assessments_module.by_id(items).get(args.entry_id)
    if found is None:
        return cli._refuse("ASSESSMENTS_UNKNOWN", f"There is no assessment connection called {_safe_id(args.entry_id)}. See them with: forgecommand assessments list")
    cli.emit({"version": record.version, "connection": {**found, "profiles": [item["name"] for item in found["profiles"]]}})
    return 0


def _assessment_summary(item: dict[str, Any]) -> dict[str, Any]:
    return {"id": item["id"], "name": item["name"], "status": item["status"], "scope": item["scope"], "url": item["url"], "auth_key": item["auth_key"], "targets": len(item["targets"]),
            "profiles": [profile["name"] for profile in item["profiles"]]}


def _profile_options(values: list[str] | None, stdin: Any = None) -> list[dict[str, Any]]:
    """``NAME=FILE`` items to profiles: each file is read here, on this machine: a plain file (no link) of at most 8 KiB holding one JSON object.  ``NAME=-`` reads that JSON from standard input instead (at most one per command)."""
    from . import cli
    profiles: list[dict[str, Any]] = []
    limit = assessments_module.MAX_CONFIG_BYTES
    if sum(1 for item in values or [] if item.partition("=")[2] == "-") > 1:
        raise cli._CliRefusal("ASSESSMENTS_REFUSED", "Only one profile can be read from standard input (NAME=-); standard input can be read once. Put the others in files (NAME=FILE). Nothing was changed.")
    for item in values or []:
        name, equals, path_text = item.partition("=")
        if not equals or not name or not path_text:
            raise cli._CliRefusal("ASSESSMENTS_REFUSED", "A profile is written NAME=FILE (or NAME=- to read it from standard input), for example quick-scan=quick-scan.json. Nothing was changed.")
        if path_text == "-":
            raw = (stdin if stdin is not None else sys.stdin.buffer).read(limit + 1)
            if len(raw) > limit:
                raise cli._CliRefusal("ASSESSMENTS_REFUSED", f"The profile for {_safe_id(name)} on standard input must be at most {limit // 1024} KiB. Nothing was changed.")
        else:
            path = Path(path_text)
            if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
                raise cli._CliRefusal("ASSESSMENTS_REFUSED", f"The profile file for {_safe_id(name)} must be a plain file (not a link) of at most {limit // 1024} KiB. Nothing was changed.")
            try:
                raw = path.read_bytes()
            except OSError:
                raise cli._CliRefusal("ASSESSMENTS_REFUSED", f"The profile file for {_safe_id(name)} is not readable JSON. Nothing was changed.") from None
        try:
            config = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise cli._CliRefusal("ASSESSMENTS_REFUSED", f"The profile for {_safe_id(name)} is not readable JSON. Nothing was changed.") from None
        if not isinstance(config, dict):
            raise cli._CliRefusal("ASSESSMENTS_REFUSED", f"The profile for {_safe_id(name)} must hold one JSON object (the run request without its target_id). Nothing was changed.")
        profiles.append({"name": name, "config": config})
    return profiles


def _assessment_scope(values: list[str] | None) -> Any:
    return None if not values else ("deployment" if values == ["deployment"] else list(values))


def _assessment_params(args: argparse.Namespace, verb: str) -> tuple[str, dict[str, Any]]:
    if verb in {"remove", "probe"}:
        return f"assessments.{verb}", {}
    if verb in {"enable", "disable"}:
        return "assessments.change", {"status": "enabled" if verb == "enable" else "disabled"}
    params: dict[str, Any] = {}
    for option, field in (("name", "name"), ("url", "url"), ("key", "auth_key")):
        if getattr(args, option, None) is not None:
            params[field] = getattr(args, option)
    if args.target:
        params["targets"] = list(args.target)
    if args.profile:
        params["profiles"] = _profile_options(args.profile)
    scope = _assessment_scope(args.scope)
    if verb == "add":
        params["scope"] = scope or "deployment"
        return "assessments.add", params
    if scope is not None:
        params["scope"] = scope
    if not params:
        from . import cli
        raise cli._CliRefusal("ASSESSMENTS_NOTHING_NAMED", "Name something to change: --name, --url, --key, --target, --profile or --scope. Nothing was changed.")
    return "assessments.change", params


def _mcp_params(args: argparse.Namespace, verb: str) -> tuple[str, dict[str, Any]]:
    if verb == "remove":
        return "mcp.remove", {}
    if verb == "probe":
        return "mcp.probe", {}
    if verb == "accept-tools":
        return "mcp.change", {"accept_tools": True}
    if verb == "mark-read-only":
        if bool(args.tool) == bool(args.none):
            from . import cli
            raise cli._CliRefusal("MCP_MARK_ONE_FORM", "Say which tools to mark, either --tool NAME (once for each accepted tool that only reads) or --none (to clear every mark), not both and not neither. "
                                  "Example: forgecommand mcp mark-read-only tools-one --tool read_file --plan. Nothing was changed.")
        return "mcp.change", {"read_only_tools": [] if args.none else list(args.tool)}
    if verb in {"enable", "disable"}:
        return "mcp.change", {"status": "enabled" if verb == "enable" else "disabled"}
    if verb in {"assign", "unassign"}:
        return f"mcp.{verb}", _assignment_params(args, verb)
    argv = [item for item in (args.argv or [])]
    if verb == "add":
        params: dict[str, Any] = {"name": args.name, "kind": args.kind, "scope": args.scope}
        if args.url is not None:
            params["url"] = args.url
        if argv:
            params["command"] = argv
        if args.key is not None:
            params["auth_key"] = args.key
        return "mcp.add", params
    params = {}
    if args.name is not None:
        params["name"] = args.name
    if args.url is not None:
        params["url"] = args.url
    if args.key is not None:
        params["auth_key"] = None if args.key.strip().lower() == "none" else args.key
    if argv:
        params["command"] = argv
    if not params:
        from . import cli
        raise cli._CliRefusal("MCP_NOTHING_NAMED", "Name something to change: --name, --url, --key, or a new program after --. Nothing was changed.")
    return "mcp.change", params


def _confirm_command(argv: list[str], digest: str) -> str:
    """The command that applies a plan: what was typed, with ``--plan`` replaced by ``--confirm DIGEST`` (before ``--`` when a program follows)."""
    words = [word for word in argv if word != "--plan"]
    at = words.index("--") if "--" in words else len(words)
    return " ".join(["forgecommand", shlex.join(words[:at]), "--confirm", digest, *([shlex.join(words[at:])] if at < len(words) else [])])


def _change(args: argparse.Namespace, cli: Any, group: Group, verb: str) -> int:
    from .intents import IntentError, IntentPreconditionFailed, IntentService, local_principal
    from .qualification_run import _default_ask, _yes, interactive_terminal
    plan_only, confirm = bool(args.plan), args.confirm
    if confirm is not None and not DIGEST.fullmatch(confirm.strip().lower()):
        raise cli._CliRefusal(f"{group.code}_BAD_DIGEST", f"--confirm takes the digest that `forgecommand {group.command} {verb} ... --plan` printed (64 letters and digits). Nothing was changed.")
    if not plan_only and confirm is None and not interactive_terminal():
        raise _needs_terminal(group, verb)
    target = args.entry_id
    if not store_module.ENTRY_ID.fullmatch(target):
        raise cli._CliRefusal(f"{group.code}_REFUSED", f"The id {_safe_id(target)} is not allowed. Use 1 to 48 lowercase letters, digits or hyphens, starting with a letter or digit. Nothing was changed.")
    settings, database = _open(args, group, verb, reading=plan_only)
    state_dir = Path(settings.database).parent
    principal = local_principal(state_dir)
    record = SettingsStore(database).current()
    if not record.readable:
        raise cli._CliRefusal(f"{group.code}_REFUSED", f"The stored settings cannot be read safely ({record.problem}), so nothing can be changed. Check them with: forgecommand settings show")
    intent_type, params = _skill_params(args, verb, settings) if group is SKILL else _assessment_params(args, verb) if group is ASSESSMENTS else _mcp_params(args, verb)
    params["based_on"] = record.version
    service = IntentService(database, root=settings.root, holds_plans=False)
    try:
        shown = service.preview(principal, intent_type, target, params)
    except IntentError as exc:
        return cli._refuse(f"{group.code}_REFUSED", str(exc))
    preview, digest = shown["preview"], shown["precondition_digest"]
    from .registry_intents import NOTHING_WOULD_CHANGE
    if preview["blocked"] == NOTHING_WOULD_CHANGE:
        cli.emit({"status": "UNCHANGED", "group": group.command, "action": verb, "id": target, "version": record.version, "notes": []})
        return 0
    if preview["blocked"]:
        return cli._refuse(f"{group.code}_REFUSED", preview["blocked"])
    base = {"group": group.command, "action": verb, "id": target, "title": preview["title"], "lines": list(preview["changes"]), "notes": list(preview["warnings"])}
    if plan_only:
        shown_plan = {"status": "PLAN", **base, "precondition_digest": digest, "settings_version": record.version}
        if not cli._OUTPUT.json:          # (the words only: the JSON result keeps its shape)
            shown_plan["confirm_command"] = _confirm_command(cli._OUTPUT.argv, digest)
        cli.emit(shown_plan)
        return cli.EXIT_CONFIRMATION_REQUIRED          # (a plan was shown and nothing changed: the same exit code as `repo add --plan`)
    if confirm is None:
        for line in [preview["title"], *preview["changes"], *preview["warnings"]]:
            print(terminal_safe(line), file=sys.stderr)
        if not _yes(_default_ask("Make this change? [y/N]")):
            cli.emit({"status": "DECLINED", "message": "You did not answer yes, so nothing was changed."})
            return 0
    else:
        digest = confirm.strip().lower()
    try:
        result = cli._submit_local(service, state_dir, intent_type, target, params, precondition=digest)
    except IntentPreconditionFailed:
        return cli._refuse(f"{group.code}_PLAN_STALE", f"The registry or the command is not what that plan described (the settings changed since, or this is a different command), so nothing was changed. "
                           f"Make a new plan with `forgecommand {group.command} {verb} ... --plan`.")
    except ConductorError as exc:      # (an intent the controller refused or could not complete: its own plain words)
        return cli._refuse(f"{group.code}_REFUSED", str(exc))
    if verb == "probe":
        cli.emit({"status": "PROBED", **base, **{key: result[key] for key in ("version", "notes", "entry", "probe", "health") if key in result}, "lines": list(result.get("lines") or base["lines"])})
        return 0 if (result.get("probe") or {}).get("ok") else 1          # (the check was made and kept; a connection that could not be reached or is not a tool server is "unhealthy": exit 1)
    if verb == "validate":
        cli.emit({"status": "CHECKED", **base, **{key: result[key] for key in ("version", "notes", "entry", "verdicts", "linter_version") if key in result}, "lines": list(result.get("lines") or base["lines"])})
        return 0
    cli.emit({"status": "UNCHANGED" if result.get("unchanged") else "CHANGED", **base, **{key: result[key] for key in ("version", "was_version", "notes", "entry", "lint", "variant", "candidate") if key in result},
              "lines": list(result.get("lines") or base["lines"])})
    return 0
