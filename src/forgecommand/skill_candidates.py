"""Skills the agents propose: candidate instruction packages, and the rules around promoting them (FC-25, D-075, ECO-D-006).

An agent drafts a **candidate** skill under ``skill-candidates/<new-skill-id>/`` as ordinary work (a request, a confirmed plan, sandboxed work, the controller's verification, a person's approval of the
task).  Nothing is a skill until a person **promotes** it (``skills.adopt_candidate``): the files are read from the approved candidate commit in Git, checked, and registered.  This module is the pure half:
the folder and write scope, the objective an agent is given, the candidate rule, the registry entry a promotion makes, the enable gate and the words shown about them.  The Git reads, the approval checks and
the intent live where the rest of the registry lives (``skill_variant_adoption``, ``registry_intents``); the two-step route that plans the drafting is ``skill_adapt`` (one route for two purposes).

* **A candidate is an instruction package, nothing more.**  Every file outside ``fixtures/`` is Markdown, ``SKILL.md`` carries front matter with a ``name`` and a ``description``, and any fixtures must parse
  with the fixture parser.  A candidate that holds a script, or declares a program or a tool, is refused; a procedure belongs in the project's repository, as a script or a check.
* **Promoting grants nothing.**  The entry is ``registered`` (not enabled, not assigned), declares no programs or tools, is limited to the task's project, and is owned by the person who promoted it.  The
  sandbox, the policies, the assignments and every approval stay as they are.
* **An agent-created skill is enabled only on evidence.**  ``enable_gate`` refuses to enable one unless a current passing fixture run exists for its package, or an administrator records an override with a
  reason.  A skill that was imported is not judged by this rule.
* **A new version is a new candidate under a new id.**  Promoting under an id that is already registered is refused, with the words that name ``skills.change``.

No model, provider or product name appears here.
"""
from __future__ import annotations

from typing import Any, Mapping

from . import skill_store as store
from . import skill_variants as variants_module

INTENT = "skills.adopt_candidate"
FOLDER_ROOT = "skill-candidates"
DRAFT_COMMAND = "forgecommand skill draft"
ADOPT_COMMAND = "forgecommand skill adopt-candidate"
SUGGEST_COMMAND = "forgecommand skill suggest"
FIXTURES_COMMAND = "forgecommand skill fixtures"
FIXTURE_RUN_COMMAND = "forgecommand skill fixture-run"
PROVENANCE_KIND = "agent-created"
FORMAT = store.FORMATS[0]
MAX_NOTE_CHARS = variants_module.MAX_NOTE_CHARS
OVERRIDE_MIN_CHARS = 10
OVERRIDE_MAX_CHARS = 300
TEXT_SUFFIX = ".md"
GRANTS_NOTHING = "Promoting registers the skill only: it is not enabled or assigned, it declares no programs or tools, and it grants nothing."


class CandidateRefused(store.SkillEntryInvalid):
    """A candidate that cannot be promoted; the message says what failed, why it matters and what to do.  Nothing was stored."""


# ====================================================================================================== the folder and the objective
def folder(skill_id: str) -> str:
    """The folder, in the repository, a candidate is written to: ``skill-candidates/<new skill id>`` (no trailing slash)."""
    return f"{FOLDER_ROOT}/{skill_id}"


def write_scope(skill_id: str) -> str:
    """The one write scope the drafting task is given: everything under the folder, nothing else."""
    return f"{folder(skill_id)}/**"


def scope_is_confined(patterns: Any, skill_id: str) -> bool:
    """Whether every write scope a task holds lies inside the candidate's folder (the same rule as for a variant, ``skill_variants.confined_to``)."""
    return variants_module.confined_to(patterns, folder(skill_id))


def objective(skill_id: str, *, suggestion_kind: str | None = None, key_digest: str | None = None) -> str:
    """The standard objective ``skill draft`` gives the planner: one folder to write, an instruction package in Markdown, no scripts, no programs or tools.  When the request names a suggestion, only its kind
    and the short digest of its key are added (never the text of any task's objective)."""
    base = folder(skill_id)
    text = (f"Draft a new skill, an instruction package, named {skill_id}. Write it under {base}/ and change nothing outside that folder. "
            f"Put a SKILL.md at the root of {base}/ that starts with a front matter block (a line of three dashes, then one `name: ...` line and one `description: ...` line, then a closing line of three dashes) "
            "and then the instructions an agent should follow, and add any other Markdown files (*.md) the instructions need. "
            f"You may add fixtures under {base}/fixtures/ (each fixture is a folder with a fixture.json and its seed files under seed/). "
            "Write no scripts and declare no programs or tools: every file outside fixtures/ must be Markdown. "
            "If the repeated work is a procedure rather than guidance, do not put it here; propose a script in the project's repository instead, as a different request.")
    if suggestion_kind:
        text += f" This draft answers a suggestion of the kind {suggestion_kind} (key digest {key_digest or 'not given'})."
    return text


# ====================================================================================================== the candidate rule
def _refuse(what: str, why: str, todo: str) -> CandidateRefused:
    return CandidateRefused(f"{what} {why} {todo} Nothing was stored.")


def front_matter(files: Mapping[str, bytes]) -> dict[str, str]:
    """The ``name`` and ``description`` of the candidate's ``SKILL.md`` front matter, or ``CandidateRefused`` in plain words."""
    from . import skill_lint
    try:
        values, _warnings = skill_lint.parse_front_matter(files[store.REQUIRED_FILE].decode("utf-8"))
    except (KeyError, UnicodeDecodeError, skill_lint.FrontMatterError) as exc:
        raise _refuse(f"The {store.REQUIRED_FILE} of the candidate has no readable front matter ({str(exc)[:160]}).", "A skill is registered under the name and description its own front matter gives.",
                      f"Ask for the draft again with a front matter block holding a name and a description (for example with: {DRAFT_COMMAND} --id your-skill-id --project your-repository).") from None
    missing = [key for key in ("name", "description") if not values.get(key, "").strip()]
    if missing:
        raise _refuse(f"The front matter of the candidate's {store.REQUIRED_FILE} has no {' and no '.join(missing)}.", "A skill is registered under the name and description its own front matter gives.",
                      "Ask for the draft again with both.")
    return {"name": values["name"].strip(), "description": values["description"].strip()}


def placeable_problems(files: Mapping[str, bytes]) -> list[str]:
    """The files outside ``fixtures/`` that are not Markdown (a candidate is an instruction package: no scripts, no data files), as plain sentences."""
    return [f"{path!r} is not a Markdown file" for path in sorted(files) if not store.is_fixture_path(path) and not path.endswith(TEXT_SUFFIX)]


def fixture_names(files: Mapping[str, bytes]) -> list[str]:
    """The names of the candidate's fixtures that parse (the fixture parser itself judges them; this only reads the result)."""
    from . import skill_fixtures
    return [item.name for item in skill_fixtures.parse(files).fixtures]


def candidate_facts(files: Mapping[str, bytes]) -> dict[str, Any]:
    """What a person is shown about the files of a candidate, after every check: the front matter, the files with line counts (never contents) and the fixtures that parse.  ``CandidateRefused`` when the
    candidate rule does not hold: a placeable file that is not Markdown, no usable front matter, or a fixture that does not parse."""
    problems = placeable_problems(files)
    if problems:
        raise _refuse(f"The candidate breaks the candidate rule: {'; '.join(problems[:5])}.",
                      "A candidate is an instruction package: only Markdown instruction files (and fixtures under fixtures/) are allowed, so a script, a program or a tool can never arrive by being promoted.",
                      "Ask for the draft again, and put a procedure in the project's repository as a script or a check instead.")
    meta = front_matter(files)
    from . import skill_fixtures
    parsed = skill_fixtures.parse(files)
    if parsed.problems:
        raise _refuse(f"A fixture of the candidate cannot be used: {str(parsed.problems[0])[:240]}", "A fixture that cannot be parsed could never give the evidence that enabling the skill needs.",
                      "Ask for the draft again with a corrected fixture, or without fixtures.")
    rows = [{"path": path, "lines": len(files[path].decode("utf-8", "replace").splitlines())} for path in sorted(files)]
    return {"name": meta["name"], "description": meta["description"], "files": rows, "fixtures": [item.name for item in parsed.fixtures]}


# ====================================================================================================== the registry entry
def build_entry(*, skill_id: str, name: str, digest: str, owner: str, project: str, request_id: str) -> dict[str, Any]:
    """The entry a promotion registers: registered (never enabled), an instruction package with no declared programs or tools and no adapter kinds, limited to the task's project, owned by whoever promoted
    it, from ``agent-created`` with the request (or the plan, or the task) it came from."""
    return store.canonical_skill({"id": skill_id, "name": name, "version": "", "digest": digest, "format": FORMAT, "adapter_kinds": [], "declared_tools": [], "declared_executables": [], "owner": owner,
                                  "scope": f"project:{project}", "provenance": {"kind": PROVENANCE_KIND, "ref": request_id}, "status": "registered"})


def is_agent_created(entry: Mapping[str, Any] | None) -> bool:
    provenance = entry.get("provenance") if isinstance(entry, Mapping) else None
    return isinstance(provenance, Mapping) and provenance.get("kind") == PROVENANCE_KIND


# ====================================================================================================== the enable gate
def enable_gate(entry: Mapping[str, Any], *, passing: bool, override_reason: str | None, administrator: bool) -> str | None:
    """Why this agent-created skill cannot be enabled now, in plain words, or ``None``.  Judged only for an entry whose provenance is ``agent-created``; an imported skill passes.  ``passing`` is whether a
    current passing fixture run exists for the package as it is now; ``override_reason`` is an administrator's recorded reason to enable without one."""
    if not is_agent_created(entry):
        return None
    skill_id = str(entry.get("id"))
    if override_reason is not None:
        if not administrator:
            return (f"Only an administrator can enable the agent-created skill {skill_id} without fixture evidence, and you are not one. Run its fixtures ({FIXTURE_RUN_COMMAND} {skill_id} --endpoint your-endpoint "
                    f"--reason \"checking the candidate\") and enable it once a run passes, or ask an administrator. Nothing was changed.")
        return None
    if passing:
        return None
    return (f"The skill {skill_id} was created by an agent, so it is enabled only when a current fixture run of its package passes (none does). Running fixtures uses the agent runtime, so only an administrator "
            f"at the workstation command line can do it: add fixtures to the skill if it has none, then ask an administrator to run them ({FIXTURES_COMMAND} {skill_id} lists them, {FIXTURE_RUN_COMMAND} {skill_id} "
            "--endpoint your-endpoint --reason \"checking the candidate\" runs them), and enable it once a run passes. An administrator can instead enable it "
            "with a recorded reason (--override-reason, 10 to 300 characters). Nothing was changed.")


def override_problem(value: Any) -> str | None:
    """Why an override reason is not acceptable (plain words), or ``None``: 10 to 300 characters of text that does not look like a secret."""
    if not isinstance(value, str) or not OVERRIDE_MIN_CHARS <= len(value.strip()) <= OVERRIDE_MAX_CHARS:
        return f"The override reason is text of {OVERRIDE_MIN_CHARS} to {OVERRIDE_MAX_CHARS} characters that says why the skill may be enabled without fixture evidence. Nothing was changed."
    if store.looks_secret(value):
        return "The override reason looks like it holds a secret, so it was not accepted (it is kept in the audit trail). Give the reason in words. Nothing was changed."
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        return "The override reason must be on one line of plain text. Nothing was changed."
    return None
