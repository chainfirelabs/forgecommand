"""Step-up re-authentication for one sensitive action (FC-25.2, D-086).

Approving that an agent may run a script of a skill (``skills.approve_command``) over the network needs the person to prove, at that moment, that they are the signed-in account: the account's
own password, its authenticator code, or both, whichever the account has.  The proof is a **single-use, short-lived token** held in the controller's memory only (a restart ends every proof, which is
safe).  It is bound to the session (or device), the account, the purpose and the target, and expires 120 seconds after it is issued.  Only its SHA-256 is kept; the proof is shown once, to the person
who earned it.

* **Per action.**  A proof covers one approval of one skill, or (PX-1g) one local publication approval bound to one plan digest.  It never turns a session into a longer "elevated" session, and nothing here changes what a session may do.
* **Nothing secret is stored.**  The password and the code are checked by the credential module and are never held here; the proof id appears in no table, audit row or log, and the request that uses it
  is stored by a digest that leaves the proof out (``IntentService.request_digest``), so a replay with the same idempotency key needs no second proof.
* **Fail closed.**  An unknown, used, expired or mismatched proof approves nothing.  Any proof that is presented is spent, so a proof cannot be tried against several skills.

The checking of the factors, and the waits that grow after wrong ones, are done by ``IntentService.step_up`` with the same tools as a password change (``_guarded``); this module is the pure half.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import shlex
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable, Mapping

SKILLS = "skills.approve_command"
PUBLICATION = "publication.approve_local"
ENVIRONMENT_CONFIRM = "environment.confirm"
ADAPTER_ENABLE = "adapter.enable"
PLAN_RELEASE = "plan.release_high_risk"      # ECO-D-242: an administrator releases the hold on a high-risk plan that a plan template confirmed (the proof is bound to the digest of the tasks it releases)
SETTINGS_IMPORT = "settings.import"          # FC-UPLOAD-INTENT D7: confirming an uploaded file that can change policy, what runs where, or the storage the controller uses.  The proof is checked at confirm, by the consumer.
FLEET_IMPORT = "fleet.import"
REPO_IMPORT_BUNDLE = "repo.import_bundle"
POLICY_SET_CHECK = "policy.set_check"
POLICY_SET_GATE = "policy.set_gate"
POLICY_SET_PROFILE = "policy.set_profile"
TASK_FINALIZE = "task.finalize_candidate"
ADMIN_SESSION = "admin.session.start"          # M6-AUTH (ECO-D-188): starting an admin session on the signed-in listener; most changes inside it are not asked again (D-028)
PURPOSES = frozenset({ADMIN_SESSION, SKILLS, PUBLICATION, ENVIRONMENT_CONFIRM, ADAPTER_ENABLE, PLAN_RELEASE, SETTINGS_IMPORT, FLEET_IMPORT, REPO_IMPORT_BUNDLE, POLICY_SET_CHECK, POLICY_SET_GATE, POLICY_SET_PROFILE, TASK_FINALIZE})
PLAN_DIGEST = re.compile(r"[0-9a-f]{64}")
TTL_SECONDS = 120
MAX_PROOFS = 256                    # (a sign-in that keeps asking cannot grow the memory without bound: the oldest are dropped)
METHODS = ("password", "authenticator", "password+authenticator")
PATH = "/api/v1/step-up"
FIELDS = frozenset({"purpose", "target", "password", "code"})
SET_CHECK_FIELDS = frozenset({"purpose", "check_id", "binding", "password", "code"})      # (P8-04 b1b: the proof binds a check id and one program, so the client never names the stored target)
CHECK_ID = re.compile(r"[^\s\x00-\x1f\x7f]{1,200}")                                      # (a catalog id: at most 200 characters, no whitespace or control characters; older ids need not name a repository)
CHECK_REMOVE = "remove"
CHECK_BINDING = re.compile(r"[0-9a-f]{64}")
LOCAL = "local"                     # (the method recorded for the workstation's own command line: the operating-system account is the proof)

def no_factor_words(what: str, do_it: str, nothing: str) -> str:
    """What an account with no password and no authenticator is told for one purpose.  An account with its own sign-in can get a password from a setup code; an account that signs in
    through an identity provider cannot be given a factor here, so the workstation command line is its way."""
    return (f"This account has no password or authenticator that the controller can check here, so it cannot confirm {what} from the web. {do_it} "
            "An account with its own sign-in can ask an administrator for a one-time setup code, choose a password with it on the sign-in page, and confirm again. "
            "An account that signs in through an identity provider cannot be given a password or an authenticator here, so the workstation command line is the way for it. "
            f"{nothing}")


NO_FACTOR = no_factor_words("this approval", "Approve the script at the workstation command line (forgecommand skill approve-command).", "Nothing was approved.")
MISSING = ("Approving a script needs a fresh proof that it is you: a step-up from this page (or the step_up value it returns). The proof is missing, so nothing was approved. "
           "Confirm with your password or authenticator code when asked, then approve again.")
UNKNOWN = ("The step-up proof was not accepted: it is unknown, was already used, or has expired (a proof works once and lasts 2 minutes), so nothing was approved. "
           "Confirm with your password or authenticator code again, then approve right away.")
MISMATCH = ("The step-up proof was earned for a different action, skill, account or session than this one, so nothing was approved and the proof is spent. "
            "Confirm again for this skill, then approve it.")
POLICY_WORKSTATION = "forgecommand policy set check, giving the check's id and -- PROGRAM [ARG ...] (or --remove)"
POLICY_NO_FACTOR = no_factor_words("a change to the check catalog", "Make the change at the workstation command line (" + POLICY_WORKSTATION + ").", "Nothing was changed.")
POLICY_MISSING = ("Changing the commands the controller runs as checks needs a fresh proof that it is you: confirm with your password or authenticator code when asked "
                  "(the step-up returns the step_up value). The proof is missing, so nothing was changed. Confirm when asked, then confirm the change again.")
POLICY_UNKNOWN = ("The confirmation was not accepted: it is unknown, was already used, or has expired (a confirmation works once and lasts 2 minutes), so nothing was changed. "
                  "Confirm with your password or authenticator code again, then confirm the change right away.")
POLICY_MISMATCH = ("The confirmation was earned for a different check, program, account or session than this change, so nothing was changed and the confirmation is spent. "
                   "Preview the change again, confirm for this check and program, then confirm the change.")
GATE_WORKSTATION = "forgecommand policy set gate PROFILE --enabled true --severity high (use your profile's name and the level you want)"
PROFILE_WORKSTATION = "forgecommand policy set repo-profile REPOSITORY PROFILE (use the repository's id and the profile's name; --group GROUP assigns a group's members)"
GATE_NO_FACTOR = no_factor_words("a change that weakens an assessment gate", "Make the change at the workstation command line (" + GATE_WORKSTATION + ").", "Nothing was changed.")
PROFILE_NO_FACTOR = no_factor_words("a profile assignment that weakens an assessment gate", "Make the change at the workstation command line (" + PROFILE_WORKSTATION + ").", "Nothing was changed.")
GATE_MISSING = ("Turning an assessment gate off, or making it block only more severe findings, weakens a protection, so it needs a fresh proof that it is you: confirm with your password or "
                "authenticator code when asked (the step-up returns the step_up value). The proof is missing, so nothing was changed. Select Review again, confirm when asked, then confirm the change.")
GATE_UNKNOWN = ("The confirmation was not accepted: it is unknown, was already used, or has expired (a confirmation works once and lasts 2 minutes), so nothing was changed. "
                "Select Review again, confirm with your password or authenticator code, then confirm the change right away.")
GATE_MISMATCH = ("The confirmation was earned for a different gate change, account or session than this one, so nothing was changed and the confirmation is spent. "
                 "Select Review again, confirm for this change, then confirm the change.")
PUBLICATION_WORKSTATION = "forgecommand environment approve-local"
PUBLICATION_NO_FACTOR = no_factor_words("this publication approval", "Approve the publication at the workstation command line (" + PUBLICATION_WORKSTATION + ").", "Nothing was approved.")
PUBLICATION_MISSING = ("Approving a publication needs a fresh proof that it is you: confirm with your password or authenticator code on the Review page (the step-up returns the step_up value). "
                       "The proof is missing, so nothing was approved. Confirm when asked, then approve again.")
PUBLICATION_UNKNOWN = ("The confirmation was not accepted: it is unknown, was already used, or has expired (a confirmation works once and lasts 2 minutes), so nothing was approved. "
                       "Confirm with your password or authenticator code again on the Review page, then approve right away.")
PUBLICATION_MISMATCH = ("The confirmation was earned for a different action, plan, account or session than this one, so nothing was approved and the confirmation is spent. "
                        "Prepare the publication again if the plan changed, confirm for this plan, then approve it.")
ENVIRONMENT_WORKSTATION = "forgecommand environment confirm"
ENVIRONMENT_COMMAND_LIMIT = "The command " + ENVIRONMENT_WORKSTATION + " cannot take a draft made on the web: it confirms only a preview made at the command line."
ENVIRONMENT_NO_FACTOR = ("This account has no password or authenticator that the controller can check here, so it cannot confirm an environment from the web. "
                         "An account with its own sign-in can ask an administrator for a one-time setup code, choose a password with it on the sign-in page, and confirm again. "
                         "An account that signs in through an identity provider cannot be given a password or an authenticator here, so ask an administrator whose account has one "
                         "to draft the plan and confirm it. " + ENVIRONMENT_COMMAND_LIMIT + " Nothing was confirmed.")
ENVIRONMENT_MISSING = ("Confirming an environment binds registered repositories into one change, so it needs a fresh proof that it is you: confirm with your password or authenticator code when asked "
                       "(the step-up returns the step_up value). The proof is missing, so nothing was confirmed. Confirm when asked, then confirm the environment again.")
ENVIRONMENT_UNKNOWN = ("The confirmation was not accepted: it is unknown, was already used, or has expired (a confirmation works once and lasts 2 minutes), so nothing was confirmed. "
                       "Confirm with your password or authenticator code again, then confirm the environment right away.")
ENVIRONMENT_MISMATCH = ("The confirmation was earned for a different action, preview, account or session than this one, so nothing was confirmed and the confirmation is spent. "
                        "Confirm again for this preview, then confirm the environment.")
ADAPTER_WORKSTATION = "forgecommand adapter enable or adapter restart, giving the adapter's id and --plan"
ADAPTER_NO_FACTOR = no_factor_words("turning on or restarting an adapter", "Do it at the workstation command line (" + ADAPTER_WORKSTATION + ", then confirm the digest it prints).", "Nothing was enabled or restarted.")
ADAPTER_MISSING = ("Turning on or restarting an adapter lets the controller route work to it, so it needs a fresh proof that it is you: confirm with your password or authenticator code when asked "
                   "(the step-up returns the step_up value). The proof is missing, so nothing was enabled or restarted. Confirm when asked, then send the request again.")
ADAPTER_UNKNOWN = ("The confirmation was not accepted: it is unknown, was already used, or has expired (a confirmation works once and lasts 2 minutes), so nothing was enabled or restarted. "
                   "Confirm with your password or authenticator code again, then turn the adapter on or restart it right away.")
ADAPTER_MISMATCH = ("The confirmation was earned for a different action, adapter plan, account or session than this one, so nothing was enabled or restarted and the confirmation is spent. "
                    "Read the adapter's plan again, confirm for that plan, then turn the adapter on or restart it.")
PLAN_RELEASE_WORKSTATION = "forgecommand plan release-hold, giving the plan's id and a reason"
PLAN_RELEASE_NO_FACTOR = no_factor_words("releasing a high-risk plan", "Release it at the workstation command line (" + PLAN_RELEASE_WORKSTATION + ").", "Nothing was released.")
PLAN_RELEASE_MISSING = ("Releasing a high-risk plan lets its tasks start without anyone having confirmed the plan, so it needs a fresh proof that it is you: confirm with your password or "
                        "authenticator code when asked (the step-up returns the step_up value). The proof is missing, so nothing was released. Confirm when asked, then release the plan again.")
PLAN_RELEASE_UNKNOWN = ("The confirmation was not accepted: it is unknown, was already used, or has expired (a confirmation works once and lasts 2 minutes), so nothing was released. "
                        "Confirm with your password or authenticator code again, then release the plan right away.")
PLAN_RELEASE_MISMATCH = ("The confirmation was earned for a different action, set of held tasks, account or session than this one, so nothing was released and the confirmation is spent. "
                         "Read the plan again, confirm for what it shows now, then release it.")
TASK_FINALIZE_WORKSTATION = "forgecommand task finalize-candidate"
TASK_FINALIZE_NO_FACTOR = no_factor_words("finishing this result", "Finish it at the workstation command line (" + TASK_FINALIZE_WORKSTATION + ").", "Nothing was finalized.")
TASK_FINALIZE_MISSING = ("Finishing a result of high-risk work records the files the worker changed as one commit, so it needs a fresh proof that it is you: confirm with your password or authenticator code "
                         "when asked (the step-up returns the step_up value). The proof is missing, so nothing was finalized. Confirm when asked, then finish the result again.")
TASK_FINALIZE_UNKNOWN = ("The confirmation was not accepted: it is unknown, was already used, or has expired (a confirmation works once and lasts 2 minutes), so nothing was finalized. "
                         "Confirm with your password or authenticator code again, then finish the result right away.")
TASK_FINALIZE_MISMATCH = ("The confirmation was earned for a different action, result, account or session than this one, so nothing was finalized and the confirmation is spent. "
                          "Look at the result again, confirm for what you see, then finish it.")

ADMIN_SESSION_TARGET = "session"
FRESH_PROVIDER_SIGN_IN_SECONDS = 300      # an account with no password and no authenticator may start a session within 5 minutes of signing in through the identity provider
SESSION_WORKSTATION = "forgecommand account setup-code {account}"
ADMIN_SESSION_MISSING = ("Starting an admin session needs a fresh proof that it is you: confirm with your password or authenticator code when asked (the step-up returns the step_up value). "
                         "The proof is missing, so no session was started. Once the session is active, the changes in it are shown and confirmed but not asked for again.")
ADMIN_SESSION_UNKNOWN = ("The confirmation was not accepted: it is unknown, was already used, or has expired (a confirmation works once and lasts 2 minutes), so no session was started. "
                         "Type your password or authenticator code again, then start the session right away.")
ADMIN_SESSION_MISMATCH = ("The confirmation was earned for a different action, account or session than this one, so no session was started and the confirmation is spent. "
                          "Type your password or authenticator code again on this page, then start the session.")


def admin_session_no_factor(account_name: str, provider_label: str | None) -> str:
    """What an account with no password and no authenticator is told when it tries to start an admin session from the web.  With an identity provider, a fresh sign-in there is
    the proof; without one, the workstation names the guided command that gives the account a password (the workstation command line itself is an administrator without a session)."""
    head = "This account has no password or authenticator that the controller can check, so it cannot confirm that it is you before an admin session starts. "
    if provider_label:
        return (head + f"Sign out, sign in again with {provider_label}, and start the admin session within {FRESH_PROVIDER_SIGN_IN_SECONDS // 60} minutes of that sign-in; "
                "or turn on an authenticator on the Account page and try again. Nothing was started.")
    command = SESSION_WORKSTATION.format(account=shlex.quote(account_name) if account_name else "the account's name")
    return (head + f"An administrator at the workstation can give this account a password with `{command}` (the person chooses it with the setup code it shows), "
            "or make the admin change at the workstation command line, which needs no admin session. You can also turn on an authenticator on the Account page and try again. "
            "Nothing was started.")


@dataclass(frozen=True)
class Rules:
    """What differs between the purposes: the shape of the target, the words, and the factor prompts.  TTL, single use, the binding and the memory-only storage are the same for every purpose."""
    target_ok: Callable[[str], bool]
    usage: str
    target_help: str
    what: str                # (what the person is confirming, for the field help)
    no_factor: str
    missing: str
    unknown: str
    mismatch: str
    note: str


RULES: dict[str, Rules] = {
    ADMIN_SESSION: Rules(lambda target: target == ADMIN_SESSION_TARGET,
                         'Send {"purpose": "admin.session.start", "target": "session"} with the account\'s "password" and/or authenticator "code". Nothing was checked.',
                         'target is the word session. Nothing was checked.', "starting an admin session",
                         admin_session_no_factor("", None), ADMIN_SESSION_MISSING, ADMIN_SESSION_UNKNOWN, ADMIN_SESSION_MISMATCH,
                         "Use this proof once, in admin.session.start itself (params.step_up). It works for this session only, for 2 minutes."),
    SKILLS: Rules(lambda target: 0 < len(target) <= 48,
                  'Send {"purpose": "skills.approve_command", "target": "<skill id>"} with the account\'s "password" and/or authenticator "code". Nothing was checked.',
                  "target is the id of the skill the approval is for. Nothing was checked.", "this approval", NO_FACTOR, MISSING, UNKNOWN, MISMATCH,
                  "Use this proof once, in the approval itself (params.step_up). It works for this skill only, in this session, for 2 minutes."),
    PUBLICATION: Rules(lambda target: PLAN_DIGEST.fullmatch(target) is not None,
                       'Send {"purpose": "publication.approve_local", "target": "<the plan\'s plan_digest>"} with the account\'s "password" and/or authenticator "code". Nothing was checked.',
                       "target is the plan_digest of the publication plan the approval is for: 64 lowercase hexadecimal characters. Nothing was checked.", "this publication approval",
                       PUBLICATION_NO_FACTOR, PUBLICATION_MISSING, PUBLICATION_UNKNOWN, PUBLICATION_MISMATCH,
                       "Use this proof once, in the approval itself (params.step_up). It works for this publication plan only, in this session, for 2 minutes."),
    ENVIRONMENT_CONFIRM: Rules(lambda target: PLAN_DIGEST.fullmatch(target) is not None,
                               'Send {"purpose": "environment.confirm", "target": "<the preview\'s digest>"} with the account\'s "password" and/or authenticator "code". Nothing was checked.',
                               "target is the digest of the environment preview being confirmed: 64 lowercase hexadecimal characters. Nothing was checked.", "this environment confirmation",
                               ENVIRONMENT_NO_FACTOR, ENVIRONMENT_MISSING, ENVIRONMENT_UNKNOWN, ENVIRONMENT_MISMATCH,
                               "Use this proof once, in the confirmation itself (params.step_up). It works for this preview only, in this session, for 2 minutes."),
    ADAPTER_ENABLE: Rules(lambda target: PLAN_DIGEST.fullmatch(target) is not None,
                          'Send {"purpose": "adapter.enable", "target": "<the adapter plan\'s plan_digest>"} with the account\'s "password" and/or authenticator "code". Nothing was checked.',
                          "target is the plan_digest of the adapter enable or restart plan being confirmed (`" + ADAPTER_WORKSTATION + "` prints the same digest): 64 lowercase hexadecimal characters. Nothing was checked.",
                          "turning on or restarting this adapter", ADAPTER_NO_FACTOR, ADAPTER_MISSING, ADAPTER_UNKNOWN, ADAPTER_MISMATCH,
                          "Use this proof once, in the enable or restart request itself (params.step_up). It works for this adapter plan only, in this session, for 2 minutes."),
    PLAN_RELEASE: Rules(lambda target: PLAN_DIGEST.fullmatch(target) is not None,
                        'Send {"purpose": "plan.release_high_risk", "target": "<the release preview\'s precondition_digest>"} with the account\'s "password" and/or authenticator "code". Nothing was checked.',
                        "target is the precondition_digest of the plan release being confirmed (the digest of the tasks it releases; `" + PLAN_RELEASE_WORKSTATION + "` prints the same digest): "
                        "64 lowercase hexadecimal characters. Nothing was checked.",
                        "releasing this high-risk plan", PLAN_RELEASE_NO_FACTOR, PLAN_RELEASE_MISSING, PLAN_RELEASE_UNKNOWN, PLAN_RELEASE_MISMATCH,
                        "Use this proof once, in the release request itself (params.step_up). It works for the tasks the release showed only, in this session, for 2 minutes."),
    POLICY_SET_CHECK: Rules(lambda target: len(target) == 48,
                            'Send {"purpose": "policy.set_check", "check_id": "<the check\'s id>", "binding": "<the preview\'s argv_sha256, or remove>"} with the account\'s "password" and/or authenticator "code". Nothing was checked.',
                            "check_id is the id of the check (1 to 200 characters, no spaces) and binding is the argv_sha256 the preview returned (64 lowercase hexadecimal characters), or the word remove. Nothing was checked.",
                            "this change to the check catalog", POLICY_NO_FACTOR, POLICY_MISSING, POLICY_UNKNOWN, POLICY_MISMATCH,
                            "Use this proof once, in the change itself (params.step_up). It works for this check and this program only, in this session, for 2 minutes."),
    POLICY_SET_GATE: Rules(lambda target: PLAN_DIGEST.fullmatch(target) is not None,
                           'Send {"purpose": "policy.set_gate", "target": "<the preview\'s plan_digest>"} with the account\'s "password" and/or authenticator "code". Nothing was checked.',
                           "target is the plan_digest the gate change's preview returned: 64 lowercase hexadecimal characters. Nothing was checked.",
                           "this change to the assessment gate", GATE_NO_FACTOR, GATE_MISSING, GATE_UNKNOWN, GATE_MISMATCH,
                           "Use this proof once, in the change itself (params.step_up). It works for this gate change only, in this session, for 2 minutes."),
    POLICY_SET_PROFILE: Rules(lambda target: PLAN_DIGEST.fullmatch(target) is not None,
                              'Send {"purpose": "policy.set_profile", "target": "<the preview\'s plan_digest>"} with the account\'s "password" and/or authenticator "code". Nothing was checked.',
                              "target is the plan_digest the profile assignment's preview returned: 64 lowercase hexadecimal characters. Nothing was checked.",
                              "this profile assignment", PROFILE_NO_FACTOR, GATE_MISSING, GATE_UNKNOWN, GATE_MISMATCH,
                              "Use this proof once, in the assignment itself (params.step_up). It works for this assignment only (this profile, these repositories), in this session, for 2 minutes."),
    TASK_FINALIZE: Rules(lambda target: PLAN_DIGEST.fullmatch(target) is not None,
                         'Send {"purpose": "task.finalize_candidate", "target": "<the preview\'s precondition_digest>"} with the account\'s "password" and/or authenticator "code". Nothing was checked.',
                         "target is the precondition_digest of the finalize preview being confirmed (the digest of the result and file list you were shown): 64 lowercase hexadecimal characters. Nothing was checked.",
                         "finishing this result", TASK_FINALIZE_NO_FACTOR, TASK_FINALIZE_MISSING, TASK_FINALIZE_UNKNOWN, TASK_FINALIZE_MISMATCH,
                         "Use this proof once, in the finish request itself (params.step_up). It works for this result and file list only, in this session, for 2 minutes."),
}


def _import_rules(purpose: str, what: str, applying: str, workstation: str) -> Rules:
    """The words of the four upload-confirm purposes (FC-UPLOAD-INTENT D7); each is bound to the confirmed preview's plan digest."""
    no_factor = no_factor_words(what, f"Do it at the workstation command line ({workstation}).", "Nothing was applied.")
    return Rules(lambda target: PLAN_DIGEST.fullmatch(target) is not None,
                 f'Send {{"purpose": "{purpose}", "target": "<the preview\'s plan_digest>"}} with the account\'s "password" and/or authenticator "code". Nothing was checked.',
                 f"target is the plan_digest of the preview of {what} being confirmed: 64 lowercase hexadecimal characters. Nothing was checked.", f"{what}",
                 no_factor,
                 f"Confirming {what} needs a fresh proof that it is you: confirm with your password or authenticator code when asked (the step-up returns the step_up value). The proof is missing, so nothing was applied. Confirm when asked, then confirm again.",
                 f"The confirmation was not accepted: it is unknown, was already used, or has expired (a confirmation works once and lasts 2 minutes), so nothing was applied. Confirm with your password or authenticator code again, then confirm {what} right away.",
                 f"The confirmation was earned for a different action, preview, account or session than this one, so nothing was applied and the confirmation is spent. Preview again if the file changed, confirm for that preview, then confirm {what}.",
                 f"Use this proof once, in the confirmation itself (params.step_up). It works for this preview only, in this session, for 2 minutes ({applying}).")


RULES.update({
    SETTINGS_IMPORT: _import_rules(SETTINGS_IMPORT, "importing settings", "settings import", "forgecommand settings import"),
    FLEET_IMPORT: _import_rules(FLEET_IMPORT, "importing a Fleet", "Fleet import", "forgecommand fleet import"),
    REPO_IMPORT_BUNDLE: _import_rules(REPO_IMPORT_BUNDLE, "importing a repository bundle", "bundle import", "forgecommand repo import-bundle"),
})


def check_target(check_id: str, binding: str) -> str:
    """The stored binding of a ``policy.set_check`` proof: the first 48 hex characters of SHA-256(check id NUL binding).  Derived on the controller, never taken from the client as a target, so a
    proof earned for one check and one program cannot confirm another."""
    return hashlib.sha256((check_id + "\0" + binding).encode("utf-8", "replace")).hexdigest()[:48]


def emergency_refusal(purpose: str) -> str:
    """What the emergency administrator is told at the step-up stage (R-b1b-R2 S2): it can never step up, so no proof is issued.  A policy change names the workstation command; anything else is a plain refusal."""
    commands = {POLICY_SET_CHECK: ("a change to the check catalog", POLICY_WORKSTATION), POLICY_SET_GATE: ("a change that weakens an assessment gate", GATE_WORKSTATION),
                POLICY_SET_PROFILE: ("a profile assignment that weakens an assessment gate", PROFILE_WORKSTATION)}
    if purpose in commands:
        what, command = commands[purpose]
        return (f"The emergency administrator cannot confirm {what} from the web, because it has no account to confirm with, so nothing was checked and no proof was issued. "
                f"Make the change at the workstation command line ({command}). Nothing was changed.")
    return "The emergency administrator cannot step up: it has no account to confirm with, so no proof was issued and nothing was approved. Use the workstation command line or sign in with an administrator account."


def purpose_of(data: Any) -> str:
    """The purpose a request asks for when it is one we know, else the first (so a malformed request is refused with the same words as before)."""
    purpose = data.get("purpose") if isinstance(data, Mapping) else None
    return purpose if isinstance(purpose, str) and purpose in RULES else SKILLS


class StepUpRefused(Exception):
    """A proof that cannot be used; the message says what failed, why it matters and what to do.  Nothing is approved.

    When the proof WAS found and spent but belongs to another digest, purpose, account or session, ``step_up_id`` and ``method`` carry that proof's public id and the way it was earned, so a caller can
    record which confirmation was used (PX-1f-1, S2).  They are ``None`` for a missing, unknown, used or expired proof, so existing callers are unchanged."""

    def __init__(self, message: str, step_up_id: str | None = None, method: str | None = None) -> None:
        super().__init__(message)
        self.step_up_id = step_up_id
        self.method = method


@dataclass(frozen=True)
class Proof:
    step_up_id: str          # (a public id for the audit trail; not the proof)
    session: str
    account_id: str
    purpose: str
    target: str
    method: str
    expires_at: datetime


@dataclass
class Spend:
    """What a caller hands ``PolicyAdmin.apply`` to confirm a change (P8-04 b1b, Sol S1/S4/R2): the session and account the proof is for, and the raw proof the person sent, and nothing else.
    It carries no way to spend anything and no record: ``PolicyAdmin`` spends the proof itself, on the controller's own ``StepUpProofs``, for the target it works out.  ``asked`` (the target a
    proof was asked for) and ``spent`` (the real record the controller handed back) are filled in by ``PolicyAdmin`` only, so the caller can audit; nothing reads them as authority."""
    session: str | None
    account_id: str
    proof: Any
    asked: str | None = None
    spent: Proof | None = None


def digest(proof: str) -> str:
    return hashlib.sha256(proof.encode("utf-8", "replace")).hexdigest()


def public_id(proof_digest: str) -> str:
    return "su-" + proof_digest[:16]


def method_of(has_password: bool, has_authenticator: bool) -> str | None:
    """How an account confirms: both factors when it has both, else the one it has; ``None`` when it has neither (it cannot confirm from the web)."""
    if has_password and has_authenticator:
        return "password+authenticator"
    return "password" if has_password else ("authenticator" if has_authenticator else None)


def factors_of(db: Any, account_id: str) -> tuple[bool, bool]:
    """``(has a password, has an active authenticator)`` for an account, from the credential tables (reading only; no hash, seed or code)."""
    password = bool(db.query("SELECT 1 FROM password_credentials WHERE account_id=?", (account_id,)))
    authenticator = bool(db.query("SELECT 1 FROM authenticators WHERE account_id=? AND state='active'", (account_id,)))
    return password, authenticator


def check_fields(data: Any, *, has_password: bool, has_authenticator: bool) -> tuple[str, str, str | None, str | None]:
    """``(purpose, target, password, code)`` of a request body, or ``ValueError`` in plain words.  A factor the account does not have is not asked for, and one it has must be given."""
    rules = RULES[purpose_of(data)]
    set_check = purpose_of(data) == POLICY_SET_CHECK
    fields, needed = (SET_CHECK_FIELDS, {"purpose", "check_id", "binding"}) if set_check else (FIELDS, {"purpose", "target"})
    if not isinstance(data, Mapping) or set(data) - fields or not needed <= set(data):
        raise ValueError(rules.usage)
    for key in fields & set(data):
        if not isinstance(data[key], str) or len(data[key]) > 300:
            raise ValueError(f"{key} must be text of at most 300 characters. Nothing was checked.")
    purpose = data["purpose"]
    if purpose not in PURPOSES:
        raise ValueError(f"This step-up is for {', '.join(sorted(PURPOSES))} only. Nothing was checked.")
    if set_check:
        check_id, binding = data["check_id"], data["binding"]
        if CHECK_ID.fullmatch(check_id) is None or (binding != CHECK_REMOVE and CHECK_BINDING.fullmatch(binding) is None):
            raise ValueError(rules.target_help)
        target = check_target(check_id, binding)
    else:
        target = data["target"]
        if not target or not rules.target_ok(target):
            raise ValueError(rules.target_help)
    password, code = data.get("password"), data.get("code")
    if has_password and not password:
        raise ValueError(f"Enter your password to confirm {rules.what}. Nothing was checked.")
    if has_authenticator and not (code or "").strip():
        raise ValueError(f"Enter the 6-digit code from your authenticator app to confirm {rules.what}. Nothing was checked.")
    return purpose, target, (password if has_password else None), (code if has_authenticator else None)


class StepUpProofs:
    """The proofs that are alive now, by the SHA-256 of the proof.  In memory only; thread-safe."""

    def __init__(self, clock: Callable[[], datetime]) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._live: dict[str, Proof] = {}

    def issue(self, *, session: str, account_id: str, purpose: str, target: str, method: str) -> tuple[str, Proof]:
        """``(the proof, its record)``.  The proof is returned once and not kept."""
        proof = secrets.token_urlsafe(16)          # 128 bits
        key = digest(proof)
        record = Proof(public_id(key), session, account_id, purpose, target, method, self._clock() + timedelta(seconds=TTL_SECONDS))
        with self._lock:
            self._drop_expired()
            while len(self._live) >= MAX_PROOFS:
                self._live.pop(next(iter(self._live)))
            self._live[key] = record
        return proof, record

    def consume(self, proof: Any, *, session: str | None, account_id: str, purpose: str, target: str) -> Proof:
        """The proof's record, once.  Raises ``StepUpRefused`` for a missing, unknown, used, expired or mismatched proof; a proof that is presented is spent either way."""
        rules = RULES.get(purpose, RULES[SKILLS])
        if not isinstance(proof, str) or not proof:
            raise StepUpRefused(rules.missing)
        with self._lock:
            found = self._live.pop(digest(proof), None)
            self._drop_expired()
        if found is None or found.expires_at <= self._clock():
            raise StepUpRefused(rules.unknown)
        if (found.session, found.account_id, found.purpose, found.target) != (session, account_id, purpose, target):
            raise StepUpRefused(rules.mismatch, found.step_up_id, found.method)
        return found

    def end_session(self, session: str) -> None:
        """Forget the proofs earned in a session that has ended."""
        with self._lock:
            for key in [key for key, record in self._live.items() if record.session == session]:
                del self._live[key]

    def _drop_expired(self) -> None:
        now = self._clock()
        for key in [key for key, record in self._live.items() if record.expires_at <= now]:
            del self._live[key]
