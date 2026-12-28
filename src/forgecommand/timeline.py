"""The Status page's recent-events timeline (Stage 16c, D-024): the audit trail told in plain English.

Pure.  Controller audit rows go in; sentences written here come out.  Nothing the audit row says in free text (its ``reason``, its
``details_json``, an actor's words) is ever copied into a sentence, so no secret, path or worker output can reach the page: a sentence
is a fixed phrase plus, at most, a task's name or id, a repository or request identifier and one switch name read from an allowlist.  A reader
who may read a task and is not an administrator gets its title, ``(step "NAME")`` (ECO-D-224), and so does the stopped-work summary; the name
comes from the task's record, bounded and redacted, never from the audit row.  An administrator gets the task id instead (ECO-D-231), and
there the entry repeats the id as ``sentence_task``, so a page can link that one place without guessing at words a person typed.  A reader who
may not read the task gets neither.  One exception, deliberate
(FC-31.2): the ``TASK_CANCEL_REQUESTED`` row tells who canceled a task (a kind of actor, and an account's plain name) and the reason that person typed, one
line, cut at 200 characters and passed through the secret redactor.  A principal's id and the other details stay in the audit row, except one: an admin session
started from a password sign-in is named by that sign-in's recorded browser and address (row 78), and its ``session:`` id is sent apart as ``technical`` label and
value pairs for the page's Technical details, never in the sentence.

Each event type belongs to one *kind*.  The default view shows every kind except ``routine`` (bookkeeping the controller writes all
day); ``kind=routine`` shows only that.  An event type this release does not know is routine, never hidden and never invented.

The Status page's cancellation log (FC-31.6b, D-117) is a named list, ``LOG_OUTCOMES``, not a kind: the ``failure`` kind holds much that is not a stopped work
item and the ``cancellation`` kind holds follow-ons of one cancel.  A listed row adds ``outcome`` (canceled or failed), ``by`` and ``what`` (the same reading of
``_cancel_parts`` the sentence uses, with the work item left to its own column); work the reader may not read gets no id, name or reason.  A type not listed never
appears in the log and stays in the recent events.
"""
from __future__ import annotations

import json
import re
from typing import Any, Callable, Mapping

from . import task_names, visibility

KINDS = ("dispatch", "approval", "cancellation", "failure", "configuration", "qualification", "fleet", "token", "account", "signin", "request", "routine")
KIND_WORDS = {
    "dispatch": "Work and dispatch", "approval": "Approvals and reviews", "cancellation": "Cancellations", "failure": "Failures and refusals",
    "configuration": "Configuration and switches", "qualification": "Qualification", "fleet": "Fleet changes", "token": "Access tokens",
    "account": "Accounts and sharing", "signin": "Sign-in activity", "request": "Requests", "routine": "Routine bookkeeping",
}
DEFAULT_LIMIT = 100
SCAN_LIMIT = 2000  # newest audit rows examined to find `limit` matches; bounded so a rare kind cannot scan the whole ledger

_SWITCH_WORDS = {"paused": "Dispatch", "workers_drain": "Worker draining", "emergency_stop": "Emergency stop"}

# event type -> (kind, sentence).  "{task}" and "{repository}" become " for task T-1" style tails when present.
_EVENTS: dict[str, tuple[str, str]] = {
    "TASK_CREATED": ("dispatch", "A task was created{task}."),
    "OBJECTIVE_PLANNED": ("dispatch", "A plan was prepared{repository}."),
    "ATTEMPT_CREATED": ("dispatch", "A new attempt was prepared{task}."),
    "ATTEMPT_LEASED": ("dispatch", "A worker was reserved{task}."),
    "WORKER_STARTED": ("dispatch", "A worker started{task}."),
    "DOCUMENTATION_WORKER_DISPATCHED": ("dispatch", "A documentation worker was started{task}."),
    "ENVIRONMENT_EXECUTION_STARTED": ("dispatch", "A multi-repository run started."),
    "DEFERRED_RETRY_APPLIED": ("dispatch", "A deferred retry was applied{task}."),
    "RESULT_INGESTED": ("dispatch", "A worker's result was collected{task}."),
    "LATE_RESULT_RECOVERED": ("dispatch", "A late worker result was recovered{task}."),
    "CANDIDATE_FINALIZED": ("dispatch", "A candidate change was finalized{task}."),
    "FINALIZED_RESULT_VERIFICATION_STARTED": ("dispatch", "Checks started for a finalized result{task}."),
    "COMPLETED_NO_CHANGE": ("dispatch", "A worker finished with no change{task}."),
    "DOCUMENTATION_VERIFIED": ("dispatch", "Documentation was verified{task}."),
    "INTEGRATION_STARTED": ("dispatch", "Local integration started{task}."),
    "INTEGRATION_SIMULATED": ("dispatch", "A local integration was simulated; nothing was published{task}."),
    "DISPATCH_DEFERRED": ("dispatch", "Starting a task was put off{task}."),
    "DISPATCH_REFUSED": ("failure", "The controller refused to start a task{task}."),
    "DISPATCH_REFUSED_CAPACITY": ("failure", "A task was not started because capacity was full{task}."),
    "DISPATCH_CAPABILITY_EXCLUDED": ("failure", "A model was skipped when choosing a worker{task}."),
    "DISPATCH_CAPABILITY_EXCLUDED_UNQUALIFIED": ("qualification", "A model was skipped because it is not qualified{task}."),
    "DISPATCH_FAILED": ("failure", "Starting a worker failed{task}."),
    "DISPATCH_STOP_UNPROVEN": ("failure", "A worker could not be proven stopped{task}."),
    "INTEGRATION_FAILED": ("failure", "Local integration failed{task}."),
    "INTEGRATION_ABANDONED": ("failure", "Local integration was abandoned{task}."),
    "RESULT_REJECTED": ("failure", "A worker's result was rejected{task}."),
    "AUTOMATED_REVIEW_UNAVAILABLE": ("failure", "Automated review could not run on a change that had passed its checks{task}; a person decides what happens next."),
    "AUTOMATED_REVIEW_RESUMED": ("dispatch", "Automated review was resumed on a change that had passed its checks{task}."),
    "RESULT_TRANSFER_REJECTED": ("failure", "A transferred result was rejected{task}."),
    "RESULT_TRANSFER_CONFLICT": ("failure", "A transferred result conflicted with an earlier one{task}."),
    "ACP_REJECTED_RUNNER_STOPPED": ("failure", "A result was refused because the runner had already stopped{task}."),
    "REPAIR_EXHAUSTED": ("failure", "The allowed repair attempts ran out{task}."),
    "REMOTE_RECONCILE_REFUSED": ("failure", "Reconnecting to a remote machine was refused{task}."),
    "MACHINE_ABANDONED": ("failure", "Work on a machine that stopped answering was abandoned{task}."),
    # Stage 18a (D-037, D-043, D-044): machines that connect out to the controller.  Fixed phrases only; a machine's ID, an address or a worker's words never reach a sentence.
    "MACHINE_CODE_CREATED": ("configuration", "An administrator made a one-time code for a new machine to join."),
    "MACHINE_CODE_REVOKED": ("configuration", "An administrator revoked an unused code for a new machine."),
    "MACHINE_ENROLLED": ("configuration", "A machine enrolled with a one-time code and is quarantined until it is approved."),
    "MACHINE_ENROLLMENT_REFUSED": ("failure", "A machine could not enroll because it cannot keep an agent inside its sandbox."),
    "MACHINE_APPROVAL_RECORDED": ("configuration", "A machine was approved; it gets work only when its test job passes."),
    "MACHINE_APPROVED": ("configuration", "A machine passed its test job and can now take work."),
    "MACHINE_TEST_FAILED": ("failure", "A machine's test job did not pass, so it was given no work."),
    "MACHINE_REFUSED": ("failure", "A machine was refused; its certificate no longer works."),
    "MACHINE_REVOKED": ("failure", "A machine's access was revoked; its certificate is refused from now on."),
    "MACHINE_TELEMETRY_GRANTED": ("configuration", "An administrator let a machine report the state of its model services to the controller."),
    "MACHINE_TELEMETRY_REVOKED": ("configuration", "An administrator took back a machine's permission to report the state of its model services."),
    "MACHINE_TELEMETRY_ENDED": ("failure", "A machine's permission to report its model services ended because the machine was refused or revoked."),
    "MACHINE_CERTIFICATE_RENEWED": ("routine", "A machine renewed its certificate."),
    "MACHINE_CERTIFICATES_SUPERSEDED_UNUSED": ("routine", "A machine renewed again, so certificates it never picked up were retired."),
    "MACHINE_SILENT": ("failure", "A machine went silent, so its step was stopped and will be tried again elsewhere{task}."),
    "REMOTE_JOB_FENCED": ("failure", "A machine stopped its own agent because it could not reach the controller{task}."),
    "REMOTE_AUTOMATIC_RETRY": ("dispatch", "A step on a silent machine was started again on another machine{task}."),
    "REMOTE_RECOVERED_WORK_RECEIVED": ("dispatch", "Partial work came back from a machine that had gone silent{task}; it is kept as evidence only."),
    "REMOTE_RECOVERED_WORK_IMPORTED": ("dispatch", "Partial work from a machine that had gone silent was stored for review and was not applied{task}."),
    "REMOTE_RECOVERED_WORK_REJECTED": ("failure", "Partial work from a machine that had gone silent failed the controller's checks and was not stored{task}."),
    # Stage 18b (D-037, D-045): Kubernetes clusters that run agents as pods.  Fixed phrases only; a cluster's ID, a pod's name or a cluster's words never reach a sentence.
    "CLUSTER_ADDED": ("configuration", "An administrator added a Kubernetes cluster; it is quarantined until it has been checked and approved."),
    "CLUSTER_CHANGED": ("configuration", "An administrator changed a Kubernetes cluster's configuration; it gets no new steps until the new version passes its check and test job."),
    "CLUSTER_CHECKED": ("configuration", "A Kubernetes cluster was checked (its permissions, its network policy and a probe pod)."),
    "CLUSTER_TEST_JOB": ("configuration", "A Kubernetes cluster's small test job finished and the controller judged it."),
    "POD_CREDENTIAL_REDEEMED": ("dispatch", "A pod redeemed its step's one-time credential{task}."),
    "POD_CREDENTIAL_REFUSED": ("failure", "A pod's one-time credential was used by someone else or by the wrong pod, so the step was stopped{task}."),
    "POD_REPORT_REFUSED": ("failure", "A pod was not cut off from the network or not isolated as its cluster was approved for, so the step was not run{task}."),
    "POD_IMAGE_REFUSED": ("failure", "A pod ran a different image than the cluster is configured for, so its step was stopped or its result refused{task}."),
    "POD_PARTIAL_WORK_LOST": ("failure", "A pod went silent and was removed; its partial work went with its storage{task}."),
    "POD_CERTIFICATE_REVOKED": ("dispatch", "A pod's step ended without the pod finishing it and its Job was removed, so the pod's certificate for the step was revoked{task}."),
    # Stage 18c (D-037, D-046): machines reached over SSH, and model services restarted on a remote machine.  Fixed phrases only; a machine's ID, an address, a key or a service's name never reaches a sentence.
    "SSH_MACHINE_ADDED": ("configuration", "An administrator added a machine to reach over SSH, with its host key pinned; it is quarantined until it has been checked and approved."),
    "SSH_MACHINE_CHANGED": ("configuration", "An administrator changed an SSH machine's configuration; it gets no new steps until the new version passes its check and test job."),
    "SSH_MACHINE_CHECKED": ("configuration", "An SSH machine was checked (the connection, its pinned host key, its worker and the self-test every worker passes)."),
    "SSH_MACHINE_TEST_JOB": ("configuration", "An SSH machine's small test job finished and the controller judged it."),
    "SERVICE_DECLARED": ("configuration", "An administrator declared a model service on a remote machine as one a person may ask to have restarted."),
    "SERVICE_DECLARATION_WITHDRAWN": ("configuration", "An administrator stopped declaring a model service on a remote machine as restartable."),
    "SERVICE_RESTART_REQUESTED": ("configuration", "A person asked for a model service on a remote machine to be restarted; its endpoint gets no new work from now on."),
    "SERVICE_RESTART_NOW": ("configuration", "An administrator chose to restart a model service now, so the steps running on it were interrupted to be started again."),
    "SERVICE_RESTART_COMMANDED": ("configuration", "A remote machine was asked to restart a model service."),
    "SERVICE_RESTART_DONE": ("configuration", "A model service was restarted, the same model came back healthy, its test job passed and its endpoint gets work again."),
    "SERVICE_RESTART_KEPT_HELD": ("failure", "A model service restart did not end well, so its endpoint stays held and gets no work until a restart works."),
    "WORKER_STOP_NOTICE_ACCEPTED": ("configuration", "A remote machine told the controller its agent for a job had stopped; the notice is kept exactly as sent, so a repeat can be checked against it."),
    "PROCESS_GROUP_OPTIN_GRANTED": ("configuration", "An administrator allowed one remote worker identity to run on process-group identity; it stays unqualified and is not qualification evidence."),
    "PROCESS_GROUP_OPTIN_REVOKED": ("configuration", "An administrator revoked a remote worker's process-group opt-in; it refuses untrusted agent jobs without a job cgroup again."),
    "PROJECT_FORGET_REQUESTED": ("configuration", "An administrator (or the controller, after a repository was removed from a machine) asked a remote machine to forget its cached project copies; the controller stopped using them at once."),
    "PROJECT_FORGET_DELIVERED": ("configuration", "The controller carried a request to forget cached project copies to the remote machine (the first time, and again each time it is resent after a not-settling answer); only after the first is the machine's answer kept."),
    "PROJECT_FORGET_RESULT": ("configuration", "A remote machine answered the request to forget its cached project copies."),
    "RETAINED_RELEASE_REQUESTED": ("configuration", "An administrator asked a remote machine to delete one RETAINED worker folder; the machine checks again and may refuse."),
    "RETAINED_RELEASE_RESULT": ("configuration", "A remote machine answered the request to delete a RETAINED worker folder."),
    "RETAINED_RELEASE_EXPIRED": ("configuration", "A request to delete a RETAINED worker folder had no answer from the machine within an hour; it is no longer sent and may be asked again."),
    "FOLDER_COPY_WRITTEN_OFF": ("configuration", "A person accepted that a copy of a shared folder may never be confirmed gone from a machine, and wrote it off with a reason. Nothing was removed."),
    "FOLDER_COPY_REMOVAL_REQUESTED": ("configuration", "An administrator asked a machine to remove one held copy of a shared folder; the machine checks again and may refuse."),
    "FOLDER_COPY_REMOVAL_RESULT": ("configuration", "A machine answered the request to remove a held copy of a shared folder."),
    "FOLDER_COPY_REMOVAL_EXPIRED": ("configuration", "A request to remove a held folder copy had no answer from the machine within an hour; it is no longer sent and may be asked again."),
    "FOLDER_COPY_REMOVAL_LATE_RESULT": ("configuration", "A machine answered an expired request to remove a held folder copy; the request stays expired."),
    "RETAINED_RELEASE_LATE_RESULT": ("configuration", "A remote machine answered an expired request to delete a RETAINED worker folder; the request stays expired."),
    "SERVICE_RESTART_CANCELED": ("configuration", "A model service restart ended before anything was sent to the machine, so its endpoint was released."),
    "REQUEST_ANSWER_FAILED": ("failure", "A question could not be answered."),
    "REQUEST_SORT_UNAVAILABLE": ("failure", "A request could not be sorted automatically."),
    "AUTHENTICATION_FAILED": ("signin", "A sign-in was refused because the access token was missing or invalid{address}."),
    "SIGN_IN": ("signin", "{who} signed in{device}{address}."),
    "SIGN_IN_REPEATED_FAILURES": ("signin", "Sign-ins kept failing{address}; that address now waits longer between attempts (nothing is blocked for good)."),
    "EMERGENCY_ADMIN_USED": ("signin", "The emergency administrator signed in at the workstation."),
    "EMERGENCY_ADMIN_SIGN_IN_FAILED": ("signin", "An emergency administrator sign-in was refused because the passphrase was wrong."),
    "PASSWORD_SIGN_IN_FAILED": ("signin", "A password sign-in was refused{address}."),
    "PASSWORD_SESSION_ENDED": ("signin", "A password sign-in ended."),
    "PASSWORD_SESSIONS_ENDED": ("signin", "A person's password sign-ins were ended."),
    "ADMIN_SESSION_STARTED": ("signin", "{who} started an admin session{device}{address}."),
    "ADMIN_SESSION_ENDED": ("signin", "{who}'s admin session{device}{address} ended: {why}."),
    "EMERGENCY_ADMIN_INITIALIZED": ("account", "The emergency administrator was set up on the workstation."),
    "EMERGENCY_ADMIN_ROTATED": ("account", "The emergency administrator's passphrase was replaced."),
    "EMERGENCY_ADMIN_ACKNOWLEDGED": ("account", "A use of the emergency administrator was acknowledged."),
    "ACCOUNT_REMOVED": ("account", "An account was removed; its access tokens were revoked."),
    "SETUP_CODE_ISSUED": ("account", "An administrator issued a one-time setup code for a person."),
    "SETUP_CODE_USED": ("account", "A person chose their password with a setup code."),
    "PASSWORD_RESET": ("account", "An administrator reset a person's password and issued a setup code; their sign-ins ended."),
    "PASSWORD_CHANGED": ("account", "A person changed their own password; their other sign-ins ended."),
    "AUTHENTICATOR_SETUP_STARTED": ("account", "A person started setting up an authenticator."),
    "AUTHENTICATOR_ENABLED": ("account", "A person turned on their authenticator."),
    "AUTHENTICATOR_DISABLED": ("account", "A person turned off their authenticator."),
    "AUTHENTICATOR_CLEARED": ("account", "An administrator cleared a person's authenticator."),
    "TOKEN_SCOPES_CHANGED": ("token", "A device was restricted to reading, or given back the permissions of its tokens."),
    "ACCOUNT_CREATED": ("account", "An account was created."), "ACCOUNT_RENAMED": ("account", "An account was renamed."),
    "ACCOUNT_ROLE_CHANGED": ("account", "An account's role was changed."), "ACCOUNT_DISABLED": ("account", "An account was disabled."),
    "ACCOUNT_ENABLED": ("account", "An account was enabled again."), "ACCOUNT_DEVICE_ATTACHED": ("account", "A device was attached to an account."),
    "ACCOUNT_DEVICE_DETACHED": ("account", "A device was detached from an account."), "PROJECT_SHARED": ("account", "A project was shared with an account."),
    "PROJECT_SHARING_REVOKED": ("account", "An account's access to a project was removed."), "PROJECT_OWNER_ASSIGNED": ("account", "A project's owner was assigned."),
    "PROJECT_ADDED": ("account", "A project was added; its owner is the person who confirmed the add."),
    "PROJECT_ADD_ABANDONED": ("failure", "An add of a project was stopped before it finished; nothing was listed."),
    "PROJECT_ADD_NOTICE_ACKNOWLEDGED": ("account", "An administrator acknowledged the notice of a project add that did not finish."),
    "PROJECT_CLOUD_WISH": ("account", "A member asked for cloud access for a project they added; an administrator was told."),
    "PROJECT_CLOUD_WISH_CLOSED": ("account", "An administrator dismissed a member's request for cloud access for a project; nothing was granted."),
    "PROJECT_ADD_LOST": ("failure", "A project that was added is no longer in the controller's list of projects; it has to be added again."),
    "INTENT_REFUSED": ("failure", "An action was refused."),
    "INTENT_REFUSALS_RATE_LIMITED": ("failure", "Repeated refused actions were counted rather than listed one by one."),
    "INTENT_INTERRUPTED": ("failure", "An action was interrupted before it finished; nothing was reported as done."),
    "ERROR": ("failure", "The controller recorded an error."),
    "TASK_APPROVED": ("approval", "A person approved a change{task}."),
    "FOLDER_WRITE_STARTED": ("approval", "A write of an approved result into a person's folder started{task}."),
    "FOLDER_WRITE_DONE": ("approval", "An approved result was written into a person's folder{task}."),
    "FOLDER_WRITE_FAILED": ("failure", "A write into a person's folder stopped before it finished{task}; the report says what was written."),
    "FOLDER_WRITE_RESTORE_STARTED": ("approval", "Putting a write back in a person's folder started{task}."),
    "FOLDER_WRITE_RESTORE_DONE": ("approval", "A write in a person's folder was put back{task}."),
    "FOLDER_WRITE_RESTORE_FAILED": ("failure", "Putting a write back in a person's folder stopped before it finished{task}; the report says what was left."),
    "HUMAN_APPROVAL_REQUIRED": ("approval", "A change is waiting for a person's decision{task}."),
    "OPERATION_APPROVAL_DECIDED": ("approval", "A person decided on an operation."),
    "ENVIRONMENT_LOCAL_PUBLICATION_APPROVED": ("approval", "A local publication step was approved; nothing was pushed{task}."),
    "REVIEW_PASSED": ("approval", "An independent review passed a change{task}."),
    "REVIEW_DECISION_RECORDED": ("approval", "An independent review decision was recorded{task}."),
    "CANCELED": ("cancellation", "A task was canceled{task}."),
    "TASK_CANCEL_REQUESTED": ("cancellation", "{who} canceled a task{task}.{why}"),      # FC-31.2: who and why come from the row (see _cancel_parts), never the ids
    "CANCELLATION_COMPLETED": ("cancellation", "A cancellation finished and the worker stopped{task}."),
    "CANCELED_RESULT_CAPTURED": ("cancellation", "A canceled task's partial result was kept{task}."),
    "CANCELLATION_STOP_FAILED": ("failure", "A canceled worker could not be stopped{task}."),
    "REQUEST_CANCELLED": ("cancellation", "A request was canceled."),
    "DISPATCH_CONFIGURATION_RELOADED": ("configuration", "Configuration was reloaded before starting work."),
    "DISPATCH_CONFIGURATION_RELOAD_BLOCKED": ("configuration", "A configuration reload was refused; the earlier configuration stays in use."),
    "CAPACITY_POLICY_ACTIVATED": ("configuration", "A capacity policy was activated."),
    "CAPACITY_POLICY_CHANGED": ("configuration", "The capacity pools were changed; the new version applies each time work takes a slot, also for work that already started."),
    "POLICY_VERSION_RECORDED": ("configuration", "A new version of the policies, the retry rules or the capacity pools was recorded. New retry rules also apply to work that already started."),
    "REPOSITORY_PROFILE_ASSIGNED": ("configuration", "A repository was given a policy profile{repository}; different review rules also reach work that already started and is not yet reviewed."),
    "GROUP_CREATED": ("configuration", "A repository group was created."),
    "GROUP_RENAMED": ("configuration", "A repository group was renamed."),
    "GROUP_DELETED": ("configuration", "A repository group was deleted."),
    "GROUP_MEMBERS_ADDED": ("configuration", "Repositories were added to a repository group; they gain nothing from the group."),
    "GROUP_MEMBERS_REMOVED": ("configuration", "Repositories were removed from a repository group."),
    "GROUP_ACTION_APPLIED": ("configuration", "A change was applied to the current members of a repository group."),
    "REPOSITORY_PAUSE_CHANGED": ("configuration", "A repository was paused or resumed{repository}."),
    "REPOSITORY_REGISTERED": ("configuration", "A repository was registered{repository}."),
    "PROFILE_CHANGE": ("configuration", "A policy profile was changed."),
    "RESTORE_APPLIED": ("configuration", "A backup was restored."),
    "UPGRADE_APPLIED": ("configuration", "The controller was upgraded."),
    "MODEL_CHANGE_APPLIED": ("configuration", "A model change was applied."),
    "MODEL_ROLLBACK_APPLIED": ("configuration", "A model change was rolled back."),
    "FLEET_ACTIVATION": ("fleet", "A Fleet was activated."),
    "FLEET_CONFIRMATION": ("fleet", "A Fleet change was confirmed."),
    "FLEET_DEACTIVATION": ("fleet", "A Fleet was deactivated."),
    "FLEET_REQUALIFY_STARTED": ("fleet", "A Fleet requalification was started; new work was paused while running work finishes."),
    "FLEET_REQUALIFY_READY": ("fleet", "Every model passed requalification; the results are ready to be activated."),
    "FLEET_REQUALIFY_ACTIVATED": ("fleet", "A Fleet was activated with its new qualification, after a person confirmed the results or, when unattended renewal was on, after the controller checked them itself."),
    "FLEET_REQUALIFY_DECLINED": ("fleet", "Requalification results were not activated; the previous Fleet stays active."),
    "FLEET_REQUALIFY_NEEDS_PERSON": ("fleet", "An unattended renewal could not finish on its own; the previous Fleet stays active and a person can renew from the Status page."),
    "FLEET_REQUALIFY_CANCEL_REQUESTED": ("cancellation", "A person asked to cancel a Fleet requalification."),
    "FLEET_REQUALIFY_CANCELED": ("cancellation", "A Fleet requalification was canceled; the previous Fleet stays active."),
    "FLEET_REQUALIFY_FAILED": ("failure", "A Fleet requalification failed; the previous Fleet stays active."),
    "FLEET_REQUALIFY_INTERRUPTED": ("failure", "A Fleet requalification was interrupted; the previous Fleet stays active."),
    "PLAN_TEMPLATE_CONFIRMED": ("configuration", "A person confirmed a plan template: the bounds within which an automation principal may submit work."),
    "PLAN_TEMPLATE_REVOKED": ("configuration", "A plan template was revoked; the automation principal can no longer submit work under it."),
    "JOB_SUBMITTED": ("request", "An automation principal submitted a job inside a plan template."),
    "JOB_CONFIRMED_BY_TEMPLATE": ("approval", "The plan of a job stayed inside its plan template, so it was confirmed without a person."),
    "JOB_HELD_FOR_PERSON": ("request", "The plan of a job did not pass its plan template, so it waits for a person."),
    "JOB_CANCELLED": ("cancellation", "An automation principal canceled its job; work already done is kept."),
    "JOB_ORPHAN_CANCELLED": ("cancellation", "A request for a job that was never recorded was canceled before anything was started."),
    "UI_LAYOUT_SAVED": ("routine", "A person saved how they arranged a page (where they put the nodes of the Agent Map). This is presentation only."),
    "UI_LAYOUT_RESET": ("routine", "A person reset how they arranged a page to the automatic layout."),
    "OPERATOR_TOKEN_SCOPE_GRANTED": ("token", "A permission was added to an access token."),
    "OPERATOR_TOKEN_ISSUED": ("token", "An access token was issued."),
    "OPERATOR_TOKEN_REVOKED": ("token", "An access token was revoked."),
    "REQUEST_SORTED": ("request", "A request was sorted into a question or work."),
    "REQUEST_SWITCHED": ("request", "A request was switched between question and work."),
    "REQUEST_CONFIRMED": ("request", "A plan for a request was confirmed."),
    "REQUEST_ANSWERED": ("request", "A question was answered."),
    "CLOUD_SETTINGS_CHANGED": ("configuration", "The settings were changed (cloud connections, the air-gapped lock, the new-project default or sign-in with an identity provider)."),
    "CLOUD_ACCESS_GRANTED": ("configuration", "A repository was granted cloud access{repository}."),
    "CLOUD_ACCESS_REVOKED": ("configuration", "A repository's cloud access was revoked{repository}."),
    "PLAN_CLOUD_DECISION": ("dispatch", "Whether the planner could use cloud connections was recorded for a plan{repository}."),
    "PLAN_CHECKS_NORMALISED": ("dispatch", "A required check in a plan was changed to the form the sandbox runs."),
    "PLAN_REPLANNED": ("dispatch", "The planner was asked again because a required check could not run, or a step that changes files had none."),
    "TASK_CHECKS_NORMALISED": ("dispatch", "A task's required check was changed to the form the sandbox runs{task}."),
    "PLAN_DEFECT_FOUND": ("failure", "The plan asks for something the sandbox does not allow, so the task was stopped before it started{task}."),
    "CAPABILITY_UNAVAILABLE": ("failure", "A skill assigned to the task could not be provided, so the task was stopped before it started{task}."),
    "DISPATCH_START_STOPPED": ("failure", "The task could not be started several times in a row before any worker existed, so it was stopped to wait for a person{task}."),
    "CHECK_SANDBOX_UNAVAILABLE": ("failure", "The required checks could not run because the check sandbox is unavailable on this controller, so the task was stopped without judging the work{task}."),
    "PLAN_RECOVERY_STARTED": ("dispatch", "The controller started to repair a plan that could not run{task}."),
    "TASK_DIRECTIONS_RECORDED": ("dispatch", "A person gave directions for the next attempt{task}."),
    "TASK_REJECT_NOT_REQUEUED": ("approval", "A change was sent back, but no new attempt could start by itself, so it waits for a person{task}."),
    "REQUEST_CLEARED": ("request", "A finished request was cleared from the list; nothing was deleted."),
    "REQUEST_CLOUD_ALLOWED": ("request", "A person allowed cloud planning and review for a request's project and had the request planned again."),
    "REQUEST_PLANNED_AGAIN": ("request", "A person asked for a request to be planned again after no planner was available."),
    "REQUEST_DIRECTION_ADDED": ("request", "A person gave a direction for work in progress."),
    "REQUEST_DIRECTION_DECIDED": ("request", "What to do with a direction was decided: apply it at the next step, interrupt the running step, or prepare a corrected plan."),
    "ATTEMPT_INTERRUPTED": ("cancellation", "A running attempt was stopped because of a person's direction, its work was kept, and the task can be started again{task}."),
    "DOCUMENT_UPLOADED": ("request", "A file was uploaded to be attached to a request."),
    "DOCUMENTS_ATTACHED": ("request", "Files were attached to a request."),
    "DOCUMENTS_REMOVED": ("request", "A request's files were removed with the request."),
    "DOCUMENTS_EXPIRED": ("request", "Uploaded files that were never attached to a request were removed after 24 hours."),
    "REQUEST_RESTORED": ("request", "A cleared request was brought back into the list."),
    "REQUEST_REPLANNED": ("request", "A new plan was prepared for a request whose earlier plan could not run."),
    "REQUEST_REPLAN_CONFIRMED": ("request", "A replacement plan was confirmed and the earlier tasks that could not run were canceled."),
    "WORK_SET_CREATED": ("request", "A set of work across a group's repositories was started: a plan for each repository, decided together."),
    "WORK_SET_MEMBER_REPLANNED": ("request", "One repository of a set of work was planned again{repository}; the set's earlier decision no longer applies."),
    "CHANGE_SET_APPROVED": ("approval", "A person approved the changes of every repository in a set together; nothing was merged by this."),
    "CHANGE_SET_REJECTED": ("approval", "A person sent every change in a set back for another attempt; a new round started."),
    "CHANGE_SET_STEP_SENT_BACK": ("approval", "A change was sent back because its whole set was rejected{task}."),
    "CHANGESET_STOPPED": ("cancellation", "A person stopped every unfinished step of a set of work together; the work already produced was kept."),
    "TASK_HELD": ("dispatch", "A person held a task, so no new step of it starts until the hold is released{task}."),
    "TASK_HOLD_RELEASED": ("dispatch", "A person released the hold on a task, so its next step can start{task}."),
    "RUNTIME_FAILURE_ACKNOWLEDGED": ("approval", "A person acknowledged a failed worker{task}."),
    "TASK_STATE_CHANGED": ("routine", "A task changed state{task}."),
}
_ROUTINE_PREFIXES = ("CAPABILITY_", "CONTRACT_", "GC_", "INTENT_", "ATTESTATION", "NODE_", "OPERATOR_LABEL", "RESULT_FIELDS", "RETRY_DECISION", "SUCCEEDED")


def _identifier(value: Any) -> str | None:
    """Only a short, plain identifier is ever repeated; anything else is dropped."""
    if isinstance(value, str) and 0 < len(value) <= 128 and all(character.isalnum() or character in "._:-/@" for character in value):
        return value
    return None


def kind_of(event_type: str) -> str:
    known = _EVENTS.get(event_type)
    if known is not None:
        return known[0]
    if event_type.startswith("QUALIFICATION"):
        return "qualification"
    if event_type.startswith("FLEET_"):
        return "fleet"
    if event_type == "KILL_SWITCH_CHANGED":
        return "configuration"
    return "routine"


def _switch_sentence(details_json: Any) -> str:
    try:
        body = json.loads(details_json) if isinstance(details_json, str) and len(details_json) <= 4096 else {}
    except ValueError:
        body = {}
    switch = _SWITCH_WORDS.get(body.get("switch")) if isinstance(body, Mapping) else None
    enabled = body.get("enabled") if isinstance(body, Mapping) else None
    if switch is None or not isinstance(enabled, bool):
        return "A controller switch was changed."
    if body["switch"] == "emergency_stop":
        return "Emergency stop was turned on." if enabled else "Emergency stop was cleared."
    if body["switch"] == "paused":
        return "Dispatch was paused." if enabled else "Dispatch was resumed."
    return "Workers were set to drain." if enabled else "Workers were set to take new work again."


_SIGN_IN_AND_CLOUD_SETTINGS = frozenset({"cloud.connections", "cloud.air_gapped_lock", "cloud.new_projects_default", "sign_in.oidc"})


def _settings_sentence(details_json: Any) -> str:
    """Every settings change is recorded under ``CLOUD_SETTINGS_CHANGED``, so the sentence comes from the names of the changed settings (the keys of ``changes``; no value is read)."""
    try:
        body = json.loads(details_json) if isinstance(details_json, str) else {}
    except ValueError:
        body = {}
    changes = body.get("changes") if isinstance(body, Mapping) else None
    changed = set(changes) if isinstance(changes, Mapping) else set()
    if changed == {"models.connections"}:
        return "The model connections were changed."
    if changed == {"jobs.assignments"}:
        return "The job lists were changed."
    if changed == {"models.connections", "jobs.assignments"}:
        return "The model connections and the job lists were changed."
    if changed and changed <= _SIGN_IN_AND_CLOUD_SETTINGS:
        return _EVENTS["CLOUD_SETTINGS_CHANGED"][1]
    return "The settings were changed."


def _words(event_type: str) -> str:
    cleaned = "".join(character for character in event_type if character.isalnum() or character == "_")[:80]
    return (cleaned[:1] + cleaned[1:].lower().replace("_", " ")) if cleaned else "Unknown event"


_ACCOUNT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$")
_ADDRESS = re.compile(r"^[A-Za-z0-9.:()\- ]{1,100}$")


def _details(value: Any) -> Mapping[str, Any]:
    try:
        body = json.loads(value) if isinstance(value, str) and len(value) <= 4096 else {}
    except ValueError:
        body = {}
    return body if isinstance(body, Mapping) else {}


# Why an admin session ended, in words: only these fixed phrases are ever repeated, whatever the row says.
_SESSION_ENDINGS = {
    "idle for 15 minutes": "it was idle for 15 minutes", "it was idle for 15 minutes": "it was idle for 15 minutes", "reached the 60-minute limit": "it reached its 60-minute limit",
    "it was ended by the administrator": "the person ended it", "ended by the person": "the person ended it", "the token was revoked": "its access token was revoked",
    "the token expired": "its access token expired", "the token no longer exists": "its access token no longer exists", "the token was restricted to reading": "its device was restricted to reading",
    "the device no longer belongs to an account": "its device no longer belongs to an account", "the account was disabled": "its account was disabled",
    "the account was removed": "its account was removed", "the account is no longer an administrator": "its account is no longer an administrator",
    "the passphrase was replaced": "the emergency passphrase was replaced",
    "the sign-in ended": "the sign-in ended", "the sign-in ran out of time": "the sign-in ran out of its time", "the sign-in no longer exists": "the sign-in no longer exists",
    "the person signed out": "the person signed out", "the person ended the sign-in": "the person ended the sign-in", "the sign-in was ended": "the sign-in was ended",
}


_ADMIN_SESSION_EVENTS = ("ADMIN_SESSION_STARTED", "ADMIN_SESSION_ENDED")


def _session_principal(event_type: str, details_json: Any) -> str | None:
    """The password sign-in an admin session row belongs to (its ``session:`` device), or ``None``."""
    if event_type not in _ADMIN_SESSION_EVENTS:
        return None
    device = _identifier(_details(details_json).get("device"))
    return device if device and device.startswith("session:") else None


def recorded_sign_in(record: Mapping[str, Any] | None) -> tuple[str | None, str | None]:
    """The browser and address in a password sign-in's record (``device_label``, ``address``), each ``None`` when it was not recorded as a plain value."""
    record = record or {}
    label, address = record.get("device_label"), record.get("address")
    return (label if isinstance(label, str) and _ACCOUNT_NAME.fullmatch(label) else None,
            address if isinstance(address, str) and address != "unknown" and _ADDRESS.fullmatch(address) else None)


def _sign_in_parts(event_type: str, details_json: Any, sign_in: Mapping[str, Any] | None = None) -> dict[str, str]:
    """The who, device and address of a sign-in row, each only when it is a plain short value (an account name, a device name, an address).

    ``sign_in`` is the recorded password sign-in (``device_label``, ``address``) of an admin session row, whose own details carry neither."""
    body = _details(details_json)
    name = body.get("account_name")
    device = _identifier(body.get("device"))
    label = body.get("device_label")
    address = body.get("address") if event_type == "SIGN_IN" else body.get("client")
    if _session_principal(event_type, details_json):      # the id is never a name: what the sign-in recorded, or nothing
        device = None
        label, address = recorded_sign_in(sign_in)
    if isinstance(label, str) and _ACCOUNT_NAME.fullmatch(label):   # a password sign-in is told by its browser ("Firefox on Linux"), not by its internal device name
        device = label
    who = name if isinstance(name, str) and _ACCOUNT_NAME.fullmatch(name) else (device or "A device")
    reason = body.get("ended_because")
    return {"who": str(who), "device": f" from {device}" if device and who != device else "",
            "address": f" at {address}" if isinstance(address, str) and _ADDRESS.fullmatch(address) else "",
            "why": _SESSION_ENDINGS.get(reason, "it ended") if isinstance(reason, str) else "it ended"}


_REASON_CHARS = 200


LOG_OUTCOMES: dict[str, str] = {
    **dict.fromkeys(("TASK_CANCEL_REQUESTED", "CANCELED", "REQUEST_CANCELLED", "JOB_CANCELLED", "CHANGESET_STOPPED"), "canceled"),
    **dict.fromkeys(("DISPATCH_FAILED", "DISPATCH_STOP_UNPROVEN", "INTEGRATION_FAILED", "INTEGRATION_ABANDONED", "RESULT_REJECTED", "RESULT_TRANSFER_REJECTED", "REPAIR_EXHAUSTED",
                     "MACHINE_ABANDONED", "CANCELLATION_STOP_FAILED", "PLAN_DEFECT_FOUND", "CAPABILITY_UNAVAILABLE", "CHECK_SANDBOX_UNAVAILABLE", "DISPATCH_START_STOPPED", "REMOTE_RECOVERED_WORK_REJECTED", "POD_PARTIAL_WORK_LOST"), "failed"),
}
LOG_FILTERS = ("all", "canceled", "failed")


def _cancel_parts(row: Mapping[str, Any], *, hide_work: bool) -> dict[str, Any]:
    """The who and why of a person's or an automation principal's cancellation (FC-31.2): a plain kind of actor (the account's name only when it is a plain short name), and the reason the person gave,
    one line, cut and passed through the secret redactor.  A reader who may not read the work gets neither.  The principal's id and the technical details stay in the audit row.

    ``who`` and ``why`` are the sentence's pieces; ``actor`` (the name alone, or the kind of actor), ``reason`` (the redacted, cut text) and ``reason_given`` are the log's (FC-31.6b)."""
    if hide_work:
        return {"who": "Someone", "why": "", "actor": "Someone", "reason": "", "reason_given": None}
    body = _details(row.get("details_json"))
    name = body.get("name")
    plain = isinstance(name, str) and _ACCOUNT_NAME.fullmatch(name) is not None
    if body.get("by") == "automation":
        who = actor = "An automation principal"
    else:
        who = f"{name} (a person)" if plain else "A person"
        actor = str(name) if plain else "A person"
    text = " ".join(str(row.get("reason") or "").split())
    if text:
        from .security import redact_text
        text = redact_text(text)
        text = text if len(text) <= _REASON_CHARS else text[: _REASON_CHARS - 1].rstrip() + "…"
    given = body.get("reason_given")
    return {"who": who, "why": f" Reason: {text}." if given and text else " No reason was given." if given is False else "", "actor": actor, "reason": text,
            "reason_given": given if isinstance(given, bool) else None}


def _log_fields(row: Mapping[str, Any], *, hide_work: bool) -> dict[str, str]:
    """``outcome``, ``by`` and ``what`` of one listed row (FC-31.6b)."""
    event_type = event_type_of(row)
    outcome = LOG_OUTCOMES[event_type]
    template = _EVENTS[event_type][1]
    fixed = template.format(task="", repository="", who="Someone" if hide_work else "", device="", address="", why="")
    if event_type == "TASK_CANCEL_REQUESTED" or (event_type == "REQUEST_CANCELLED" and "reason_given" in _details(row.get("details_json"))):
        parts = _cancel_parts(row, hide_work=hide_work)
        if hide_work:
            return {"outcome": outcome, "by": "Someone", "what": " ".join(fixed.split()) if event_type == "TASK_CANCEL_REQUESTED" else "Someone canceled a request."}
        if parts["reason_given"] and parts["reason"]:
            what = parts["reason"]
        elif parts["reason_given"] is False:
            what = "No reason was given."
        elif event_type == "TASK_CANCEL_REQUESTED":
            what = f"{parts['actor']} canceled a task."
        else:
            what = f"{parts['actor']} canceled a request."
        return {"outcome": outcome, "by": parts["actor"], "what": what}
    if hide_work:
        by = "Someone"
    elif event_type == "JOB_CANCELLED":
        by = "An automation principal"
    elif event_type == "CHANGESET_STOPPED":
        by = "A person"
    elif outcome == "failed":
        by = "Controller"
    else:
        by = "Not recorded"
    return {"outcome": outcome, "by": by, "what": fixed}


def describe(row: Mapping[str, Any], *, hide_work: bool = False, sign_in: Mapping[str, Any] | None = None, step: str | None = None) -> dict[str, Any]:
    """One audit row as ``{audit_id, occurred_at, kind, kind_label, sentence}``.  A sentence that names the task by its id adds ``sentence_task``, that id; an admin session of a password
    sign-in adds ``technical`` (its session id).  ``sign_in`` is that sign-in's record; with ``hide_work`` it is not used and there is no ``technical``.
    ``step`` is the task's shown name (ECO-D-224): the sentence then reads ``(step "NAME")`` where it would show the task id, and there is no ``sentence_task``.  The stopped-work summary
    passes it, and so does ``collect`` for a reader who is not an administrator; either passes it only for a reader of the task.  Without it the sentence names the id (ECO-D-231, what an
    administrator reads).

    With ``hide_work`` the task and project the row names are replaced by "a task in a project not shared with you" (D-033): no identifier at all, and no name."""
    event_type = str(row.get("event_type") or "")
    kind = kind_of(event_type)
    task, repository = _identifier(row.get("task_id")), _identifier(row.get("repository_id"))
    if hide_work:
        task = visibility.ANONYMOUS_LABEL if task else None
        repository = visibility.ANONYMOUS_PROJECT if repository else None
    elif task and step:
        task = task_names.in_sentence(task, step)
    if event_type == "KILL_SWITCH_CHANGED":
        sentence = _switch_sentence(row.get("details_json"))
    elif event_type == "CLOUD_SETTINGS_CHANGED":
        sentence = _settings_sentence(row.get("details_json"))
    elif kind == "signin" and event_type in _EVENTS:
        sentence = _EVENTS[event_type][1].format(**_sign_in_parts(event_type, row.get("details_json"), None if hide_work else sign_in))
    elif event_type == "TASK_CANCEL_REQUESTED":
        sentence = _EVENTS[event_type][1].format(task=f" ({task})" if task else "", **_cancel_parts(row, hide_work=hide_work))
    elif event_type == "REQUEST_CANCELLED" and "reason_given" in _details(row.get("details_json")):      # FC-31.2: a person's or an automation principal's cancel of a request tells who and why
        parts = _cancel_parts(row, hide_work=hide_work)
        sentence = f"{parts['who']} canceled a request.{parts['why']}"
    elif event_type in _EVENTS:
        sentence = _EVENTS[event_type][1].format(task=f" ({task})" if task else "", repository=f" ({repository})" if repository else "", who="", device="", address="", why="")
    else:
        sentence = f"{_words(event_type)}." + (f" ({task})" if task else "")
        if kind == "routine" and not event_type.startswith(_ROUTINE_PREFIXES):
            sentence = f"Recorded: {sentence}"
    entry = {"audit_id": int(row["audit_id"]), "occurred_at": str(row.get("occurred_at") or ""), "kind": kind, "kind_label": KIND_WORDS[kind], "sentence": sentence}
    template = _EVENTS.get(event_type)
    if task and not hide_work and not step and event_type != "KILL_SWITCH_CHANGED" and (template is None or "{task}" in template[1]):
        entry["sentence_task"] = task
    session = None if hide_work else _session_principal(event_type, row.get("details_json"))
    if session:
        entry["technical"] = [["Session id", session]]
    return entry


def event_type_of(row: Mapping[str, Any]) -> str:
    return str(row.get("event_type") or "")


def collect(rows: Any, *, limit: int, kind: str | None, reading: "visibility.Reading | None" = None, with_task: bool = False, log: str | None = None,
            sign_in_of: Callable[[str], Mapping[str, Any] | None] | None = None,
            names_of: Callable[[list[str]], Mapping[str, str]] | None = None) -> tuple[list[dict[str, Any]], bool]:
    """(up to ``limit`` timeline entries newest first, more_exist).  ``rows`` is an iterable of mappings, newest first.

    With a ``reading`` (the reader's visibility), sign-in activity is left out unless the reader is an administrator, and work the reader may not read is described
    without its task or project.  ``with_task`` (FC-33.2) adds the task id of each entry the reader may see, for the caller to turn into a link and remove.
    ``names_of`` gives the shown names (``task_names.shown``) of tasks.  The caller passes it for a reader who is not an administrator (ECO-D-224): it is asked once, only for tasks
    of selected entries the reader may read, their sentences name the step by its title, and no entry carries ``sentence_task``, also for a task that gets no name.  A request's
    cancellation and sign-in activity never get a task's name.  Without ``names_of`` (an administrator, ECO-D-231) sentences name the task id and ``sentence_task`` says which.

    With ``log`` (``all``, ``canceled`` or ``failed``; FC-31.6b) only the rows of ``LOG_OUTCOMES`` come back (``kind`` is not used), each with ``outcome``, ``by``, ``what`` and a ``work_item`` placeholder:
    the label for hidden work, "A request" for a request row, "Not recorded" otherwise.  The caller replaces the placeholder with the name of a task whose id the entry carries (never a hidden one)."""
    selected: list[dict[str, Any]] = []
    nameable: list[tuple[dict[str, Any], Mapping[str, Any]]] = []      # (entry, row) of the selected entries about a task this reader may read
    more = False
    hidden_kinds = reading.hidden_kinds() if reading is not None else frozenset()
    for row in rows:
        if log is not None and LOG_OUTCOMES.get(event_type_of(row)) not in ({"canceled", "failed"} if log == "all" else {log}):
            continue
        if hidden_kinds and kind_of(str(row.get("event_type") or "")) in hidden_kinds:
            continue
        hide = False
        if reading is not None and not reading.sees_all:
            if event_type_of(row) == "REQUEST_CANCELLED":      # (a request's cancellation names no task or project: judge it by the request it names)
                named = _details(row.get("details_json")).get("request_id")
                hide = isinstance(named, str) and not reading.request_ok(named)
            elif row.get("task_id"):
                hide = not reading.task_ok(row.get("task_id"), row.get("repository_id"))
            elif row.get("repository_id"):
                hide = not reading.project_ok(row.get("repository_id"))
        session = None if hide or sign_in_of is None else _session_principal(event_type_of(row), row.get("details_json"))
        entry = describe(row, hide_work=hide, sign_in=sign_in_of(session) if session and sign_in_of is not None else None)
        if with_task and row.get("task_id") and not hide:
            entry["task_id"] = str(row["task_id"])      # (FC-33.2: read once by the Status route, which turns it into a link for a reader of the task's project, and never sends it)
        if log is not None:
            entry.update(_log_fields(row, hide_work=hide))
            entry["work_item"] = visibility.ANONYMOUS_LABEL if hide else "A request" if event_type_of(row) == "REQUEST_CANCELLED" else "Not recorded"
        elif kind is None:
            if entry["kind"] == "routine":
                continue
        elif entry["kind"] != kind:
            continue
        if len(selected) >= limit:
            more = True
            break
        selected.append(entry)
        # (a request's cancellation is judged by its request, not by a task, so it never gets a task's name)
        if row.get("task_id") and not hide and event_type_of(row) != "REQUEST_CANCELLED" and entry["kind"] != "signin":
            nameable.append((entry, row))
    if names_of is not None:
        found = names_of(sorted({str(row["task_id"]) for _entry, row in nameable})) if nameable else {}
        for entry, row in nameable:
            name = found.get(str(row["task_id"]))
            if name:
                entry["sentence"] = describe(row, step=name)["sentence"]
        for entry in selected:
            entry.pop("sentence_task", None)
    return selected, more
