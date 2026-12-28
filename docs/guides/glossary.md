# Glossary

The words the ForgeCommand pages use, A to Z, each with a link to the guide that covers it.

## Access token

An access token is a long secret that belongs to one device. The sign-in page keeps it only for the browser tab you use it in, and an access token has no Sign out button because an administrator revokes it. See [Use an access token](sign-in.md#use-an-access-token).

## Active Fleet

The active Fleet is the one Fleet whose models take work now. The Status page names it, with its version, deployment profile, activation time and each endpoint with its roles. See [Fleet and qualification](read-status.md#fleet-and-qualification).

## Agent

An agent is a model doing one job for the controller. The Agent Map shows two kinds. Worker capabilities change code through the [agent tool](agent-tool.md#active-candidate-and-previous), the command-line program that ForgeCommand keeps its own qualified copy of. [Job connections](#job-connection) do planning, answering, review and approval advice. Whatever an agent reports stays untrusted until the controller has checked it. See [Columns](agent-map.md#columns).

## Attempt

An attempt is one try at a task. A task can have several attempts, and the Status page lists the last ten that finished or failed with their outcomes. Each new attempt works out afresh which skills and connections the task gets. See [Last 10 finished or failed attempts](read-status.md#last-10-finished-or-failed-attempts).

## Capability

A capability is what a task needs from a worker. A plan lists the capabilities it needs, and a task stops as blocked when an assigned capability is unavailable. The Agent Map shows, for each worker capability, its endpoint, model, kind of tool and machine. See [Agent Map](agent-map.md#agent-map).

## Controller

The controller is ForgeCommand's own service, the program at the center of an installation. It runs as a user service on one machine, in a container in a Docker Compose install, and as the controller pod (`forgecommand-0` under the default release name) on Kubernetes. It is not an agent, and no model makes its decisions: it keeps the records, sets the scope of each piece of work, sends tasks to workers, runs the required checks itself and keeps the evidence. A model's or a worker's account of its own work never counts as a pass. The Status page shows its state, version and rollout mode. See [Controller](read-status.md#controller).

## Decision (Needs a person)

A decision is something the controller cannot settle without a person. The Work page lists these under User attention required, and each item says whether it needs you, an operator or an administrator. See [Find what is waiting](answer-a-decision.md#find-what-is-waiting).

## Emergency sign-in

Emergency sign-in is the way in when nobody can sign in any other way. The emergency passphrase works only in a browser on the machine that runs ForgeCommand, the session ends after 15 minutes without a request, and every use is recorded. See [Emergency sign-in](sign-in.md#emergency-sign-in).

## Environment

An environment is one plan for work across several repositories. For each repository it records which folders may be changed and which checks must pass. An administrator confirms the limits before anything runs. See [What an environment is for](environments.md#what-an-environment-is-for).

## Fleet

A Fleet describes the model servers and the roles they serve. Only a Fleet that has been qualified and activated takes work, and a corrected Fleet manifest is recorded as a new version that must be qualified again. See [Fleet names and versions](fleet-qualification.md#fleet-names-and-versions).

## Job connection

A job connection is one entry on a job's list of models. The jobs are planning, review, approval advice and answering, and the controller tries each job's connections in order. When none can be used, planning, review and answering go to a person. See [Jobs and their model lists](read-status.md#jobs-and-their-model-lists).

## Machine

A machine is a computer that does work for your controller. It joins with a one-time code, connects out to the controller, and takes work only after an administrator approves it. See [Make a one-time code](machines.md#make-a-one-time-code).

## Model server

A model server is a server that runs a model, on this machine or on another machine on your private network. A server is given only tasks of the roles it has, and its place in a Fleet is called an endpoint. See [Add a role to a model server](model-server-changes.md#add-a-role-to-a-model-server).

## Plan

A plan is ForgeCommand's list of the tasks it will run for one request. A person reads it and chooses Confirm the plan or Discard the plan, and nothing starts before then. See [Confirm or cancel the plan](ask-for-work.md#confirm-or-cancel-the-plan).

## Policy

A policy profile holds the rules the controller applies to a repository's work, including its assessment gate. A change saves a new policy version, and new work and retries use it. See [Policies and retry rules](admin-page.md#policies-and-retry-rules).

## Project

A project holds your requests as a conversation. Its header shows its state, such as Working or Paused, whether it is shared, and how many decisions wait for you. See [The project header](project-controls.md#the-project-header).

## Qualification

A qualification is the record that a model passed the controller's short throwaway tasks. It is bound to the exact model, configuration, Fleet version and agent tool that were tested, so any material change needs a fresh qualification. A pass also expires, 30 days after the run by default. See [What qualification is for](fleet-qualification.md#what-qualification-is-for).

## Request

A request is what you type on the Work page to describe what you want. The controller first sorts it as a question, which is answered on the card, or as work, which is planned first. See [A question or a piece of work](ask-for-work.md#a-question-or-a-piece-of-work).

## Required checks

Required checks are the commands a task's result must pass. The controller runs them itself, and a plan lists the checks it must pass. A step that may change anything besides documentation has to run every required check. See [Plan templates](plan-templates.md#plan-templates).

## Review

Review is the step where finished work waits for a person. The Review page shows what was asked and what came back. Approving records your decision and publishes nothing, because publishing stays a step you run yourself. See [What the page is for](review-page.md#what-the-page-is-for).

## Role

A role has two meanings. On a model server, a role is a kind of task the server may be given. On an account, the role decides what the person may do. An administrator chooses it when creating the account, and an account that signs in through an identity provider gets its role from its groups at every sign-in. See [Accounts](admin-page.md#accounts).

## Safety bar

The safety bar is at the top of every page and says in words what the controller is doing. Running means it is working as usual. Paused means nothing new is dispatched. Draining means no new workers start until someone selects Resume workers. Emergency stop is cleared with Clear the emergency stop, which asks for a reason. See [The safety bar](read-status.md#the-safety-bar).

## Setup code

A setup code is a one-time code an administrator gives you the first time you sign in, or after a reset. It expires in 24 hours, and you choose your own password with it. See [Sign in with a setup code](sign-in.md#sign-in-with-a-setup-code).

## Shadow mode

Shadow mode is the default. Local work can be prepared and verified, but nothing is pushed, published or deployed, and approving merges nothing. The safety bar reads Shadow: nothing is pushed, published or deployed. See [The mode on the safety bar](read-status.md#the-mode-on-the-safety-bar).

## Skill

A skill is a folder of written instructions that an agent is given along with a task. ForgeCommand ships three starter skills, and an agent gets only the skills the controller assigns to its task. See [What you need](skills.md#what-you-need).

## Task

A task is one piece of a plan. A task shows Ready: waiting for a worker until a worker takes it. Task details shows its state, risk, attempts and last problem to an administrator. See [Task details](read-status.md#task-details).

## Tool

A tool is something an agent can call while it works, set up as a tool connection. A connection with no callable tool is never mentioned to the agent. See [How an agent calls a tool](skills.md#how-an-agent-calls-a-tool).

## Worker

A worker runs a task on a machine. The Status page counts the running workers and marks one that has reported no activity for more than 10 minutes as possibly stuck. See [Workers](read-status.md#workers).
