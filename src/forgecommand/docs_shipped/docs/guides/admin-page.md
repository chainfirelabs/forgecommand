# Use the Admin page

Manage accounts, devices, sharing, cloud access, policies, models and sign-in from one page, and know which changes the page cannot make.

## Admin

The Admin page is for the administrators of an installation. Every change on it is shown first, asked for again, checked by the controller and recorded in the audit trail. Access tokens are shown once and never stored in readable form. The page is organized in six tabs: **Accounts**, **Projects and cloud**, **Models and tools**, **Sign-in**, **Maintenance** and **Your session**. A tab with cards that need you shows a count and the words needs you or need you. **Refresh** at the top reads the page's lists again.

Where a card says a change is made at the workstation, the page has no button for it on purpose. Each section below names the command line equivalent where one exists; [Administer ForgeCommand from the command line](administer-from-the-cli.md) explains the commands.

### What are these?

Four cards have a fold with this title near the top. It explains what the card lists and has no buttons.

- Under **Stored API keys** it says that a stored key is the secret a hosted API connection uses, that its value is never shown on the page, in a log or in any record, and that each key is bound to the hosts it may be sent to. A second line says whether keys are entered on this page or at the workstation. If a key store is set, the fold gives its address. See [Stored API keys](#stored-api-keys).
- Under **Model connections** it names the three kinds of connection: a local model, an agent command-line tool and a hosted API called with a stored key. The last two are cloud routes. Operators choose on the Status page which connections each job uses, and in what order. See [Model connections](#model-connections).
- Under **Repository groups** it says that a group names several repositories for a change and grants nobody anything. A change applied to a group is previewed and reaches only the current members, so a repository added later gets nothing until someone applies it. See [Repository groups](#repository-groups).
- Under **Connected machines** it says that a machine joins with a one-time code and starts quarantined. It gets no work until it is approved and its small test job passes, and revoking it takes its access away at once. The fold also shows the command to run on the machine, or a warning when the controller has no listener for workers. See [Connected machines](#connected-machines).

The fold is missing when the stored keys or the model connections are not available, or when the groups or machines cannot be read.

## Open the page

Before the tabs appear, the page may ask for an access token, turn your sign-in away, or wait for you to start an admin session.

### Access token needed

The Admin, Work, review and Status pages show this panel when the controller wants an access token with the read scope. A visit with no saved sign-in normally goes to the sign-in page instead. You are more likely to see the panel when a saved device token has expired or been revoked. The line under the heading says why a token is asked for.

Type the token into **Access token** and select **Use this token**. The page keeps it only for this browser tab and sends it in a header, never in a cookie. On the Work, review and Status pages, a token without the read scope brings the panel back and says so. The Admin page shows **Admin is for administrators** when the controller refuses a token as not allowed.

### Admin is for administrators

A sign-in that may not use the Admin page sees this panel in place of the tabs, the admin session panel and the token prompt. It gives the controller's reason and then says Ask an administrator of this installation. The reason can be that the token belongs to automation, that no accounts exist yet, that the device belongs to no account, that the account is disabled or is an operator, or that the device is read-only. Where a command at the workstation would fix it, the reason may show that command.

## For administrators

The controller's feeds that list everyone's work by name, such as `/api/v1/tasks`, are for administrators. A browser signed in as anyone else shows this page when it opens one. You stay signed in, and opening the page changes nothing.

### This address needs an administrator

Your own requests, plans and results are on the Work page, and the link Go to Work opens it. The other link goes back to the dashboard.

## Admin session

An administrator starts an admin session before the page shows or changes anything. Until then the **Admin session** panel stands on its own, with the tabs hidden. Once a session is active, the panel moves to the **Your session** tab.

- With no session, it says No admin session is active. Select **Start admin session**. In the sheet that opens, type your password or your authenticator code to confirm that it is you, then confirm the start. The sheet names and asks for only the factor your account has: a password-only account sees the password field, a code-only account sees the code field. An account with neither signs in again with the identity provider and starts the session within 5 minutes of that sign-in. Without a provider, the sheet names the workstation command that gives the account a password (`forgecommand account setup-code NAME`). While the session is active, most changes do not ask for your password or code again. Some sensitive ones do, such as importing a settings file, or turning an adapter on or [restarting it](adapters.md#restart-a-turned-on-adapter).
- With a session, it names the account and says about how long is left. **End admin session** opens a sheet where you confirm the end.

Most changes inside a session are shown and confirmed without asking for your password or code again. Some, such as turning an adapter on or restarting it, ask for a fresh one. The session ends after 15 minutes without an admin request or when the controller restarts. It also ends when the token expires, is revoked or is restricted to reading, when the device leaves its account, or when the account is disabled, removed or no longer an administrator.

In an emergency sign-in, the panel says you are signed in as the emergency administrator and has no **Start admin session** button.

## Emergency sign-in

**Emergency sign-in** appears only in a browser on the workstation. It is for when nobody can sign in any other way. Type the passphrase you stored offline into **Emergency passphrase** and select **Sign in as the emergency administrator**. The session ends after 15 minutes without a request, a used passphrase is spent until a new one is set, and every use is recorded and shown on the Status page until an administrator acknowledges it. The emergency administrator cannot change sharing, repository cloud access, skills or tool connections, or acknowledge its own use. See [Sign in](sign-in.md) and `forgecommand admin emergency rotate`.

## Confirm sheets

Every change opens a sheet. Fill in what it asks for and select **Review the change** to see what will happen, including every rule a change would weaken. Then select **Confirm**. Pressing Enter in a field of a sheet that has a review step only reviews; a sheet without one confirms. Select **Cancel** to leave without changing anything. The controller checks the state again when you confirm, so a change made on an out-of-date page is refused with a plain message and nothing changes. A new token or a setup code is shown once; select **I have stored it** when you have it.

## Accounts

The **Accounts** card lists every person with their role, state and devices, and says how each signs in. **Create an account** at the top of the page asks for a name and a role. Each row offers:

- **Issue a setup code**: the person enters the code on the sign-in page and chooses their own password. It is shown once and expires in 24 hours.
- **Reset password**: the old password stops working and every sign-in of the account ends. A new setup code is shown.
- **End all sign-ins**: ends every sign-in of that account.
- **Rename**, **Make an operator** or **Make an administrator**, **Disable** or **Enable**, **Issue a token** and **Remove**. A removed account cannot be used again and its tokens are revoked. The last active administrator is marked and cannot be removed.

An account that signs in through an identity provider has no password buttons and no role button: its role comes from its groups at every sign-in. On the command line: `forgecommand account create`, `account set-role`, `account setup-code` and the others in [Create accounts for people](administer-from-the-cli.md#create-accounts-for-people).

## Devices and access tokens

The **Devices and access tokens** card lists each token with whether it is Full access or Read only, its owner, when it was created, when it expires and when it last signed in. It also lists the browser sign-ins of people. **Issue a token** asks for a device name, the account it belongs to, Read only or Full, and how many days it stays valid. Read only is the safe default. Each active token offers **Revoke**, **Re-issue**, **Make read-only**, **Make full again** and **Detach from** its account. A sign-in offers **End**. On the command line: `forgecommand token issue`, `token revoke` and `token list`; see [Issue access to a device](administer-from-the-cli.md#issue-access-to-a-device).

### Names a new device cannot take

The history uses some fixed words for the system, so a device with one of those names would be easy to mistake for it. A new device cannot be named `controller`, `agent`, `identity provider`, `mounted`, `shipped`, `emergency-admin`, `human` or `operator`, in any capitalization. Its name also cannot start with `local:`, `local-uid-`, `emergency`, `session-` or `session:`. It cannot start with `machine-` or `machine:` either, because the history records a connected machine that way. [Who the history names](administer-from-the-cli.md#who-the-history-names) says when each word is recorded.

A device that already has such a name keeps working. Its row says so, and the warning also shows under the card's collapsed header. There is no command that renames a device, so the row lists three commands to run on the workstation, with the new name in place of `NEW-NAME`:

1. `forgecommand token issue --principal NEW-NAME` with the old device's kind and scopes.
2. `forgecommand account attach NEW-NAME --account` and the account's name, when the old device belongs to an account.
3. `forgecommand token revoke` and the old token's id.

The old device works until its token is revoked. Its history stays under its old name.

### Devices that belong to nobody

This list at the foot of the card holds people's devices that are attached to no account. Such a device sees and changes only what it asked for itself. When there are none, the list says Every device belongs to an account. The card's summary counts the ones there are.

**Attach to an account** opens a sheet. Choose the **Account**, select **Review the change**, then confirm. The preview says that the device's past requests become the account's and that nothing is rewritten. An account that is not active is refused. On the command line: `forgecommand account attach DEVICE --account NAME`.

## Control who can see a project

The **Control who can see a project** card lists each project and who it is shared with, and the level each person has. **Share projects** asks for a person, a level and one or several projects. **Stop sharing** beside a person ends their access to that project. A project that is not shared with anyone is seen only by its owner and the administrators. On the command line: `forgecommand share grant`, `share revoke` and `share list`.

### Folders for receiving work

This card, below the projects, lists each folder where a person may receive an approved result, with the account it is set for, or "the workstation only". Only that person or the workstation can write to a folder; an administrator cannot write to another person's folder.

The card has no buttons. Change the list under **Settings** on the same tab, in the card there that is also called **Folders for receiving work**. **Add a folder** asks for the folder's full path on the controller machine, whose folder it is and an optional reason. Each listed folder has a **Remove** button, which leaves the folder and its files untouched.

With nothing listed, the card says no folder is allowed for receiving work. If the list cannot be read, the card says it is not known which folders are allowed. Try **Refresh**; if the message stays, run `forgecommand setup setting list` on the workstation to see what is wrong. `forgecommand setup setting repair` fixes a setting that does not load.

## Repository groups

The **Repository groups** card lists named sets of repositories. **Create a group** makes one. A group grants nobody anything. A group offers **Add repositories**, **Remove repositories**, **Rename**, **Delete** and, for a group with members, **Share the members**, **Stop sharing**, **Grant cloud access**, **Make local-only** and **Assign a policy profile**. A change made through a group reaches the repositories that are members now. At the workstation, the same things are commands. `forgecommand groups create example-group --label "Example group"` makes a group, `forgecommand groups add example-group example/repo` adds a registered repository, and `groups remove`, `groups rename`, `groups delete`, `groups share`, `groups unshare` and `groups cloud` do the rest. `forgecommand groups list` and `groups show` only read. Each change shows what it will do and asks y/N first. To give a group's members a policy profile, run `forgecommand policy set repo-profile --group example-group example-profile`. A pool that limits a group's members together is made with `forgecommand limits set-pool example-pool 3 --group example-group`. Like the card, both reach only the members the group has now.

## Cloud connections

The **Cloud connections** card shows whether cloud connections are on, the air-gapped lock, the default for new projects and each repository's cloud access.

### What applies now

This card gives the controller's one line about the current state of cloud connections. If the stored cloud settings cannot be read, it says so and treats cloud connections as off.

### On or off

**Turn cloud connections on** or **Turn cloud connections off** changes the setting; the button is absent while the lock is on. See [Turn cloud connections on or off](cloud-access.md#turn-cloud-connections-on-or-off).

### Air-gapped lock

While the lock is on, every cloud connection is forbidden. **Turn the lock on** also turns cloud connections off.

An administrator's device cannot remove the lock. The card says so and shows the command to run on the workstation. **Remove the lock** appears only for the emergency administrator. Cloud connections stay off after the lock is removed, until someone turns them on. See [Lock it off](cloud-access.md#lock-it-off).

### New projects on the request form

This card says whether the request form starts with cloud planning and review selected for a new project. **Pre-select cloud** turns that on and **Stop pre-selecting cloud** turns it off; both show the change before you confirm. It is off by default.

The preselection applies only while cloud connections are on and the first model on the planner's or the reviewer's list is a cloud one. The person making the request can still keep the project local. Under the same two conditions, a repository that already has cloud access, or a group in which every repository has it, starts with cloud selected whatever this card says. See [Choose the default for new projects](cloud-access.md#choose-the-default-for-new-projects).

### Repositories

This card counts the repositories with cloud access and lists every repository with its state: local only, granted cloud access, or granted but inactive, with the reason. **Grant cloud access** or **Make local-only** changes one repository. To change several, use **Grant repositories** or **Make repositories local-only** at the top of the **Cloud connections** card. Each opens a checklist labeled Repositories, or says there is nothing to change. The sheets for adding repositories to a group, or removing them, use the same label for their checklists.

A grant has no effect while cloud connections are off or the lock is on. Making a repository local-only also stops later cloud use by unfinished requests in that project, including other people's. Those requests use the local route, and granting access again does not revive their permission. A security assessment already running on its service keeps going, and the confirm sheet says what is still sent for it.

The emergency administrator sees the list without these buttons. With no repositories, the card says there are none yet. See [Let a repository use the cloud](cloud-access.md#let-a-repository-use-the-cloud).

## Policies and retry rules

The **Policies and retry rules** card shows each policy profile and operating profile, the retry rules, which profile each repository uses and the last changes. A policy profile shows its assessment gate ("Assessment gate: on, blocks at high") and offers **Change a flag**, **Change the gate**, **Copy as a new profile** and, when no repository uses it, **Delete**. **Change the gate** sets the gate on or off and the severity it blocks at, needs a reason (recorded in the history and the audit), and the preview lists every rule it weakens. Only a change that weakens the gate (turning it off, or blocking at a less severe level) asks for your password or authenticator code once more (the sheet names only the factor your account has); making the gate stricter does not. Giving a repository (or a group's members) a profile whose gate is weaker than the one it has now counts as the same weakening: it needs a reason and the same password or authenticator code once more, for that exact assignment (a stricter or equal gate needs neither). An operating profile also offers **Change an allowlist** and **Change a limit**. **Create an operating profile** at the top makes a new one. A retry rule and a repository's profile each have **Change**. Granting push, merge, self-deployment or public sync, changing the commands run as checks, or turning off human approval of high-risk work cannot be done here: the preview shows the refusal. On the command line: `forgecommand policy show` and `policy set`. `forgecommand policy export` writes the current policies, retry rules or capacity pools to a file, and `forgecommand policy import` reads such a file, shows the differences and every rule it weakens, and asks y/N. It refuses a file that is not valid.

### Enforced

A change here saves a new policy version. New work and retries use the new version. This card has no buttons. It shows the version of the policies with when it changed, who changed it, how the change arrived and the reason given, then the versions of the retry rules and the capacity pools. It also lists what only the workstation can do, such as granting one of the authority flags it names or turning off human approval of high-risk work, and the names of the checks the controller runs. To import a policy file at the workstation, run `forgecommand policy import policies.json`.

If the policies cannot be read, this card and the ones below it are replaced by a warning that gives the problem, the card summary says that no new work is started under them, and **Create an operating profile** is hidden.

### Review policies

A review policy decides, by risk and kind of work, how a change is reviewed. Each one has its own card listing its rules in order and saying which policy profiles use it. A profile with no review policy of its own uses the built-in default.

A change of review rules also reaches work that already started and is not yet reviewed. Work prepared under a named review policy goes to a person if the review rules for its repository have changed by then. Work prepared under the built-in default is reviewed by the rules in force at that time. A review already decided stays as it is.

- **Create a review policy** asks for a short id and what to start from: the built-in default's rule (a cross-model review of low and medium risk changes) or a copy of another review policy. No work uses it until a policy profile names it, which you set with **Change options** on that profile.
- **Add or change a rule** takes a rule id. An existing id changes that rule and a new one adds it, which needs a review mode. A rule can be limited by risk level, kind of work, repository, number of changed files and changed bytes, and can set a minimum reviewer tier. Leave a box empty to keep its value, or type "any" to drop a condition.
- **Remove a rule** takes one rule out. A policy must keep at least one rule.
- **Delete** appears only when no policy profile uses the review policy.

The first rule that matches a change decides its review. High and critical risk changes always go to a person, and so does a change that no rule matches. A rule with the mode `NO_MODEL_REVIEW` may cover only low risk and needs both limits on changed files and bytes. A `DETERMINISTIC_ONLY` rule may cover low and medium risk. The preview of a change lists any rule it weakens and gives the reason if it cannot be made.

### Retry rules

The card lists one rule for each kind of failure: the action, the largest number of retries and the seconds to wait before each. **Change** sets all three. With `RETRY` or `DEFER` the work is tried again after the wait, and fails once the retries are used up. The number is the most automatic retries a task may have, counting failures of every kind, so retries used by one kind of failure count against another. These two actions need at least one retry and one wait. When there are more retries than waits, the last wait repeats. `APPROVAL_REQUIRED` asks a person and `FAIL` stops, both without retrying first. Critical risk work always asks a person. A task's attempt limit can end retries sooner, and a machine that goes silent or cannot prepare a step is handled separately.

The controller reads the newest of these rules at the moment work fails, so a change also reaches work that has already started.

An operating profile has a **Retry rules** button of its own. It adds, changes or removes that profile's rule for one kind of failure. Where both have a rule, the lower retry count and the more cautious action apply.

### Which policy profile each repository uses

Each repository is listed with its policy profile. After the profile, the line may say when and by whom it was assigned, or which repository group it was assigned through. **Change** asks for the new profile and a reason. The reason and your password or authenticator code are needed when the new profile has a weaker assessment gate. The preview shows what the assignment weakens. A profile that cannot be used as it is, and an assignment that only the workstation may make, are refused there. With no repositories, the card says there are none yet.

### Checks

The **Checks** card lists the programs the controller runs to verify a repository's work. Each belongs to one registered repository, and its name is the repository id, a slash and a short name. Only names are shown. **Add a check** asks for the repository, the short name, the program as a full path and its arguments, one per line. **Change** replaces the program and arguments, and **Remove** stops the check. Each change asks you to confirm that it is you again, and new work and retries use the new version. A check whose program is not owned by root under `/usr` is marked "will not run". A check approved before checks named a repository is marked "needs its repository name", and verification of the matching repository is held until you add it again under the repository's name and remove the old entry. A skill's package checks are described in [Check a skill's package](skills.md#check-a-skills-package).

### History

This card counts and shows up to ten of the newest versions of the policies, the retry rules and the capacity pools, newest first, including capacity changes made on the **Capacity limits** card. Each entry gives the version, when and by whom it was made, how it arrived and the reason, followed by up to four lines of what changed. Assigning a profile to a repository makes no new version, so it is not listed here. The card has no buttons. At the workstation, `forgecommand policy history` shows the policies' versions, and `--document retry` or `--document capacity` shows the others.

## Settings

The **Settings** card lists the controller settings an administrator may change, each with its current value and when a change takes effect. A setting offers **Change** and, when it can be cleared, **Clear**. A list setting offers **Add a folder** or **Add an address** and a **Remove** for each entry. The **Model servers** card shows each model server's tier, max risk and slots on one line, for example "local-server-1: tier basic, max risk LOW, 1 slot", with one **Change** menu for each server. The menu offers **Tier**, **Max risk** and **Slots**. Enter, Space or the down arrow opens it, the arrow keys move through it, and Escape closes it and returns to the **Change** button. The tier is your own statement of what the model can do; the max risk is the riskiest request the server may take (requests default to MEDIUM, so a server at LOW holds them); the slots are how many requests the controller sends it at once, and the model server itself must allow that many. Each change opens the same plan and confirm sheet as the other settings and takes effect for new work at once, with no restart; the Fleet page shows a new slot count after the server's next qualification. The emergency administrator cannot change them and is told to sign in as an administrator instead. **Unattended renewal** turns on renewal of a model qualification without a person. Each change shows the value before and after. The row for dashboard addresses behind a proxy counts both lists in its heading, for example "1 address (from the start line)" or "2 addresses (1 saved, 1 from the start line)", and says "none" only when both are empty. A change to the saved list applies to the next browser request. An address on the service start line changes only when the start line changes. The folder for new projects must stay apart from the folders agents may read, the folders for receiving work and the folders people may add projects from. If the folder you choose is the same as, inside or around one of them, the change is refused before anything is written, in these words: "The folder for new projects cannot be inside a folder agents may read (/srv/example/shared), or agents could read other projects. Choose a folder outside it, or first remove /srv/example/shared from Folders agents may read." Adding a folder to one of those lists that holds the folder for new projects is refused with the matching sentence. Among them: How often the model servers are checked, Longest an assessment run may take, Model requests at the same time, Folder for new projects, and Model server service used by qualification (a **Stop using the service of** button for each server). On the command line: `forgecommand setup setting KEY --set VALUE` (or `--clear`) changes one of these, `forgecommand settings show` lists them all and `settings set` changes the others; see [Look at the settings](administer-from-the-cli.md#look-at-the-settings).

### Servers qualified at the same time, and the agent tool's program

`qualification_parallel` is how many servers' qualification runs guided setup may run at once: 2 unless changed, from 1 to 8. Change it on this card or with `forgecommand setup setting qualification_parallel --set N`; it applies at the next guided setup qualification step, with no restart.

The agent tool's program (`omp_executable`) and configuration folder (`omp_configuration_root`) change only at the terminal, with `forgecommand setup setting omp_executable --set /full/path/to/the/tool` and `forgecommand setup setting omp_configuration_root --set /full/path/to/folder`. Each prints a plan, then takes `--confirm DIGEST`. This card shows them read-only. The program must be a file the controller can run, and the folder must already exist; the command does not create it. Work keeps running the qualified copy of the tool. A new program is used once you qualify it with `forgecommand agent-tool qualify` and make it active with `forgecommand agent-tool activate`. A new folder applies before the next work starts, with no restart.

### About these settings

This card is a short note at the top of **Settings**, with no buttons. It says that these are the settings an administrator can change here, that nothing is written until you confirm, and that the previous value is kept so it can be set back. If the settings cannot be read, the cards are replaced by a warning that says why none can be changed. Select **Refresh** to try again.

### Import a settings file

This card applies a file made with `forgecommand settings export settings.json`. **Import settings file** opens a sheet that asks for the file (`.json`, at most 1 MiB), an optional reason, and your password or the code from your authenticator. The sheet asks for only the factor your account has. The preview lists what would change, and its confirm button reads Import these settings.

An import applies only these settings: cloud connections, the air-gapped lock, the cloud choice for new projects, unattended renewal, the project copy cache size and the agent setup switch. Other settings that differ are listed as not changed, each with a command to run at the workstation.

The preview is blocked, with the reason, when the file is not valid JSON, is based on an outdated version of the settings, or would change nothing here. A signed-in administrator also cannot use a file to remove the air-gapped lock. If the settings or the file differ at confirmation from what the preview showed, nothing changes and you make a new preview.

### Unattended renewal

The card shows whether the setting is on or off. **Turn unattended renewal on** or **Turn unattended renewal off** shows a preview, and the change is written when you confirm. If the settings changed since the page read them, the change is refused.

While it is on, a renewal starts only when a qualification is within 7 days of expiry, no model needs requalifying for another reason, and no work is ready or running. The controller tries once for the same expiring qualifications. After that a person renews from the Status page.

A renewal does not activate its result by itself unless every role of every model passes. It also leaves activation to a person if the settings changed after it started, if the Fleet has assistant endpoints, or if activating needs a confirmation at the workstation.

### Project copies on machines

A worker machine keeps copies of projects for later jobs. This card shows the cache size per machine, one value for every machine, up to 1 TiB. Only approved worker machines that connect with a machine certificate are offered the cache.

**Change the cache size** takes a number of bytes, or a number with MiB, GiB or TiB, and 0 turns the cache off. A preview comes before you confirm, and the change takes effect at the next report or bundle. At the workstation, `forgecommand settings set workers.project_cache_cap_bytes 20GiB` does the same. To delete the copies on one machine, see [Forget a machine's project copies](machines.md#forget-a-machines-project-copies).

## Model server network

The **Model server network** card is on the **Projects and cloud** tab, below **Settings**. It shows the controller's network policy for model servers and makes two changes to it. The line beside the title reads plain HTTP on, plain HTTP off or no policy. If the policy cannot be read, the card shows only a warning with the reason, and the line reads could not be read or not available. Select **Refresh** to try again.

### About this card

This fold is a note with no buttons. It says that the policy decides which model servers on other machines the controller may reach, and that a change is shown first and written only when you confirm it.

### Network policy

The line beside this title reads declared or none. With no declared policy, only model servers on the controller's own machine are reachable, and the fold has no buttons. With a declared policy it shows:

- each private address and the model servers that use it, if any
- each pinned certificate with its address, port, mode and any model servers that use it
- whether plain HTTP is on, and whether a written acknowledgment is held
- a warning that names any model server on another machine that uses plain HTTP

**Replace the plain-HTTP statement** records a new sentence in which an administrator accepts unencrypted traffic to model servers on the network. The sheet asks for the statement, one line of at most 600 characters, and an optional reason. Only the statement's fingerprint is kept. Replacing it does not switch plain HTTP on or off, and the statement already on record is refused.

**Switch plain HTTP off** appears while plain HTTP is on or an acknowledgment is held. The sheet asks for an optional reason. The change removes the acknowledgment and keeps the private addresses and pinned certificates. It is refused while a model server on another machine still uses plain HTTP.

Both changes follow [Confirm sheets](#confirm-sheets) and take effect when the controller next reads its settings, once no worker is running.

The page cannot remove an address. At the workstation, `forgecommand setup endpoint network --remove-target ADDRESS --plan` shows that change and prints the digest that confirms it. An address that a model server still connects to cannot be removed. `forgecommand setup endpoint network --show` prints the policy.

## Agent setup

An agent setup is a short, named, versioned set of extra instructions for the planner, the reviewer or a worker. It can also name one model and, for a worker, allow fewer skills or set lower limits. It can only narrow what an agent may do. It never widens the write scope, the checks, the tools, the network, secrets, identity or approvals.

The **Agent setup** card is on the **Projects and cloud** tab, after Model server network. Only an administrator can use it. Its summary says whether agent setup is on and how many agent setups are registered. If the stored settings cannot be read, the card says why and offers no changes.

Each change made on the card is previewed first, as in [Confirm sheets](#confirm-sheets), and each form has an optional box for the reason. If the controller finds something different when you confirm, the change is refused and you make a new preview. A refusal can use the command line's own words, "agent configuration". The audit trail records who made each change.

A choice for one task or one request is made at the command line: `forgecommand agent-config select` with `--task TASK` or `--request REQUEST`. A script can register from a JSON file with `forgecommand agent-config register --file your-agent-setup.json`.

### About agent setup

A short explanation at the top of the card: what an agent setup can give the planner, the reviewer or a worker, that it can only narrow what an agent may do, and that you choose one for a project or a task type. It has no buttons.

### Switch

Shows whether agent setup is on. It is off by default. While it is off, no agent setup is used and work runs as it does without one, but you can still register and choose.

The button reads Switch agent setup on, or Switch agent setup off while it is on. The preview for switching on shows the change and which chosen agent setups would apply from the next dispatch, or says that none is chosen for any project yet. Switching off stops all of them and keeps the registered setups and the choices. The command line changes the same setting: `forgecommand settings set agents.configurations_enabled on`.

### What applies now

A table with the columns **Project**, **Who**, **Agent setup** and **Why**. Each registered project has a line for the planner and reviewer (two lines if they differ) and one for a worker doing implementation work, plus a worker line for each task type that has a choice. The table stops at 50 projects or 200 lines.

A line with no agent setup reads "none (runs as without one)". While agent setup is off, a chosen one is marked "(not used while agent setup is off)". With no registered project, the card says there is none to show.

### Choose an agent setup

Lists each choice made for a project or a task type, with a **Clear** button. After a choice is cleared, the work runs without an agent setup unless another choice applies.

**Choose for a project** and **Choose for a task type** ask for the target and the agent setup. A new choice replaces an earlier one of the same kind (planner and reviewer, or worker) for that target. Where both a project and a task type have a choice that fits the work, the project's wins. The buttons appear once an agent setup is registered, and the project button also needs a registered project.

Each project also has a line saying what happens when its agent setup cannot be used, for example because the worker does not support it. By default the work stops and says why. **Run the baseline instead** makes it run without the setup, and **Stop instead** changes it back.

Choices for one task or one request are not listed. The card only counts them.

### Registered agent setups

Each registered setup shows its id and version, what it is for, its roles, its description, the names of the fields it sets and the stored versions. Until one is registered, the card says so.

**Register an agent setup** adds a new one. **Register a new version of** a setup is on its own entry. The form asks for:

- the id and what it is for (the planner and the reviewer, or workers). Both are fixed for a new version.
- a description of at most 200 characters, and instructions of at most 4,000, with a count beside the box.
- roles, projects and one model connection.
- skills and the runtime, turn and context limits, which only a worker setup accepts.
- whether it is offline required.

For a new version, a field left empty keeps what the current version has, and **Remove from the new version** drops the fields you tick. The page does not show stored instructions. Read them with `forgecommand agent-config show your-agent-setup`.

**Review** shows what would be stored, with the length of the instructions in place of their text. Registering applies nothing until the setup is chosen and agent setup is on. If the form is too large to send, the page says so and sends nothing; register from a file with `forgecommand agent-config register --id your-agent-setup --adapter worker --instructions-file instructions.txt`. A setup too large to store is refused in the preview.

**Roll back** appears when an earlier version is stored; otherwise the entry says there is none. You pick the version, and its content is written again as a new version. The history is never rewritten.

## Fleet and qualification

The **Fleet and qualification** card shows the active Fleet and what a requalification is doing. Its buttons, such as **Requalify and activate**, open a confirmation first. See [Read the Status page](read-status.md).

### Case time limits

This card appears when a Fleet is active. It lists the longest time one test case may take, in seconds and minutes, for the completion, answer, job and worker cases, and says whether these are the Fleet's own limits or the controller's defaults.

**Change time limits** opens a sheet with the four values, each a whole number of seconds from 10 to 86400. **Double every limit** doubles them, up to that maximum. The preview follows what you type, and nothing changes until you confirm.

- Raising limits creates a new Fleet version and makes it active at once. Recorded passes still count.
- Lowering a limit needs an administrator, who can also say how long new work may be held (4 hours if left empty, at most 24). If every recorded pass still fits, the new version is activated. Otherwise the affected models are checked again while new work is paused, and you confirm the new version when the results are ready.

The card has no button for an assistant Fleet, whose limits are fixed, or for a session that may not change them.

### Qualification needs attention

This notice appears when the active Fleet, or a Fleet still waiting to be activated, has a qualification problem and no requalification is running. It stays in view when the card is closed and gives the controller's reason, for example a qualification that expired or is about to, a failed check, or a model server that no longer matches the Fleet. When nothing needs doing, the card says so in a line of text.

- If one button can fix the cause, the notice offers **Requalify and activate**, or **Qualify and activate** for a Fleet that was imported but never activated. The confirmation names the Fleet, the reason and the models. Confirming pauses new work, lets running work finish, and checks the models one at a time. Nothing is activated until you have seen the results and confirmed. On a requalification, a model that fails stops taking work until it passes again.
- A session that may not requalify the Fleet gets no button. The notice explains how to give the device that permission at the workstation.
- If a button cannot fix the cause, the notice lists what to do instead.

### The last requalification failed

This notice appears when the last requalification failed but every model of the active Fleet still holds a valid qualification. There is nothing to requalify, so there is no requalify button, and the controller would refuse a start. The notice shows when the requalification ended and the controller's reason, which can name a next step.

**Try the activation again** is there for a session that may retry. It asks for a reason of up to 500 characters. **Review the change** then shows the Fleet, each model with its roles, qualification and expiry, and the plan digest. Nothing is activated until you select the button that names the Fleet. New work keeps running on the current Fleet until then.

The preview is blocked, with the reason, if a newer requalification has run, the Fleet is no longer active, the activation was already retried, or no plan can be made from the recorded results. It is also blocked when the activation needs a confirmation that only the workstation can give, and then it lists the commands to run there.

Under **At the workstation** are the three steps that activate the Fleet by hand. Run them in order, in the same folder.

1. `forgecommand fleet plan-activate --fleet-id <fleet id> --confirm-id <confirmation id> --json > activation-plan.json` saves the plan. You make up the confirmation id, one you have not used before. The command prints a note naming the confirmation types the plan needs. If it names more than `FLEET_ACTIVATION`, run this step again with one more `--confirm-id`, each a new id, for each extra type. Keep `--json`: without it the file holds the plan in words, which the next steps cannot read. If the plan is refused, the file holds the reason.
2. `forgecommand fleet confirm-activation --confirmation-id <confirmation id> --confirmation-type <type> --plan activation-plan.json --expires-at <time> --actor <your name> --reason "<why>"` records one confirmation. Run it once for each confirmation id from step 1, each time with a different type from the note. `<time>` is when the confirmation expires, a future time with its time zone such as `2030-01-31T12:00:00Z`.
3. `forgecommand fleet activate --event-id <event id> --plan activation-plan.json --confirm <plan digest> --actor <your name> --reason "<why>"` activates it. The plan digest is the `plan_digest` value in `activation-plan.json`, and the event id is a new name you choose. If the controller says the plan is stale, start again at step 1 with new confirmation ids.

The card's **At the workstation: the commands** section lists the same three steps.

### The last requalification was interrupted

This notice appears when the last requalification ended as interrupted while every model of the active Fleet still holds a valid qualification. It shows when it ended and the controller's reason. **Try the activation again** and **At the workstation** work as described under [The last requalification failed](#the-last-requalification-failed).

### Add roles to a model server

The **Add roles to a model server** card is shown to an administrator with a live admin session. It adds roles to a model server of the active Fleet. Choose the server, tick the roles, and add a reason if you want one. The preview shows the server, the roles added and kept, the new Fleet version, and why the whole version is qualified. The confirm is bound to that preview, so if anything changed since, it is refused and you review again. A new version that is imported but not qualified yet is listed with a **Qualify version** button. If that qualification fails, the notice names the version and points at **Qualify version**; it does not offer to try the activation again. The version's line on the card then says its qualification stopped and points to that notice. It says the same ("Its qualification stopped; see the failure above.") when the last requalification was interrupted. See [Add a role to a model server](model-server-changes.md#add-a-role-to-a-model-server).

### Turn pictures on or off

Each model server block of the Fleet card shows a **Reads pictures** line and a **Turn pictures on** or **Turn pictures off** button. An administrator signed in with a live admin session can use it. The emergency administrator, the workstation identity and automation cannot; at the workstation use `forgecommand setup endpoint pictures`. The preview shows the change, you confirm it, and the confirm is refused if the configuration changed since the preview.

Only a model server on this machine can be turned on, and it needs the `vision` role first (see [Add roles to a model server](#add-roles-to-a-model-server)). The model must really read pictures; ForgeCommand does not check this. Turning off keeps the `vision` role. The preview is refused when the active Fleet checked the server at another address. The change takes effect when the controller next reads its settings, once no worker is running. See [Turn picture input on or off](model-server-changes.md#turn-picture-input-on-or-off).

## Model connections

The **Model connections** card lists each connection by name and id, and how it serves each job whose list holds it. A line starting "In use for" names the jobs it does now. "Fallback for" names the jobs where it is further down the list, with the first entry of that list. "First on the list for" names jobs it heads but cannot be used for now. Choose which connections each job uses on the Status page. The top of the card offers **Add a local model**, **Add an agent tool** and **Add a hosted API**, and **Connect an assistant** when a guided setup is available. **Connect an assistant** stores a key, adds the connection, and after a second confirmation tests it and can qualify it. Each connection offers **Change** and **Remove**; a connection a job still uses cannot be removed, and changing the model makes it unqualified until it is qualified again. The page cannot set the program an agent tool runs (set it at the workstation with `--executable` on `forgecommand models add` or `forgecommand models edit`), and it cannot change which roles a server has: a command is needed for that (`forgecommand setup endpoint add-roles`). On the command line: `forgecommand models list`, `forgecommand models add`, `forgecommand models edit` and `forgecommand models remove`.

### What this does

In the **Connect an assistant** sheet, you fill in the API, its address, a short name, the model name and the API key, pick any jobs to use it for, and type your authenticator code if the sheet asks for it. **Review the change** then shows a block headed What this does, which lists the plan:

1. The key is stored under the short name followed by `-key`, encrypted in the controller's database, and may be sent only to the address's host.
2. A connection that uses the key is added.

These two steps send nothing to that host. After a second confirmation, the controller tests the connection with one model-list call and no prompt. If you picked jobs, it also qualifies the connection for them with short fixed cases and puts it first in their lists. While cloud connections are off or locked, the later steps wait until an administrator turns them on.

The block also shows what the controller says about storing the key, including any warnings. If the controller refuses that step, you see why and **Store the key and add the connection** stays unavailable. If you change a field, review again.

## Stored API keys

The **Stored API keys** card lists each key's name, where its value lives, the hosts it may be sent to, its status and who uses it. A key's value is never shown. **Add a key** asks for a name, where the value lives, the hosts, an optional expiry and the value, with a current authenticator code when asked. Each key offers **Replace** and **Remove**. The buttons are absent when the workstation has not allowed typing a key here. That is the default. An administrator at the workstation turns it on with `forgecommand settings set keys.admin_entry on`. After that, an administrator who signed in as a person can add or replace a key by confirming with the current authenticator code, or, with an identity provider, with a sign-in from the last five minutes. A device token cannot do it. Each account has five attempts an hour, and every attempt counts, accepted or not. See [Store a key](cloud-access.md#store-a-key) and [Rotate, test and remove a key](cloud-access.md#rotate-test-and-remove-a-key).

## Skills and Tools

The **Skills and Tools** card shows each skill's checks and each tool connection's last probe. A skill offers **Disable** or **Enable**, **Check**, **Assign** and **Remove**. When another machine can take work, the **Enable** and **Assign** sheets add a line naming those machines: a step with the skill can go there only if the machine is marked managed and its worker reports skills, and otherwise waits for or runs on the controller machine. A connection offers the same, plus **Probe**, **Accept the tools** and **Mark read-only tools**. **Mark read-only tools** opens for any connection with accepted tools, however many (up to 500): the page asks the controller for the full list and the current marks, shows every name as a checkbox (checked means marked), and offers a filter box that only hides rows (a hidden row stays checked) and a **Mark none** button that clears every checkbox. Confirming sends one change with exactly the checked names; the marks are your statement, which the controller cannot check. If the list cannot be read, the page says so and changes nothing: check that your admin session is open and try again. **Add a tool connection** records a connection without contacting it. The emergency administrator cannot change skills or connections.

### About Skills and Tools

This fold explains the terms. A skill is a folder of instructions that a step may be given to read, and a tool connection names a tool server. Registering, enabling and assigning only record a decision. The fold goes on to say when a skill or a connection reaches a step, and that a deny always wins over an allow.

For an administrator it ends with a link to the Skills and Tools page. For the emergency administrator it says instead to make changes from an administrator's device or at the workstation, with `forgecommand skill` or `forgecommand mcp`. See also [Tool connections](skills.md#tool-connections-1), [Turn the starter skills on and off](skills.md) and [Approve a script](approve-a-script.md).

### Adding a skill, and setting a program

This card has no buttons. It explains what is done at the workstation command line and gives an example command for each task:

- To add a skill from a folder: `forgecommand skill add ./example-skill --id example-skill --name "Example skill" --plan`
- To set the program a tool server runs: `forgecommand mcp add --id example-tools --name "Example tools" --kind managed-stdio --plan -- example-program --stdio`

With `--plan`, a command shows what it would do and a digest, then stops. Run it again with `--confirm` and that digest in place of `--plan` to apply it. A tool server reached at a web address can be added on this page with **Add a tool connection**. The Skills and Tools page can also add a skill that is a single `SKILL.md` file.

### Approved skill scripts

This card shows when at least one script is approved. It lists, read-only, each approval's skill, script, id, status (`active` or `stale`) and the argument shapes an agent may give it. It has no buttons and never shows a script's contents or a path on disk. You approve and revoke on the Skills and Tools page or at the workstation command line, as [Approve a skill or script](approve-a-script.md) describes. For a project's skill, the page also needs the change level on that project, and approving asks for your password or authenticator code.

### All assignments

This card counts the assignments and lists them, one line each: whether it is a skill or a tool connection, its name, and whom it is allowed or denied for. It has no buttons. To take an assignment away, use **Unassign** on that skill's or connection's own card. With nothing assigned it reads "Nothing is assigned yet, so no step is given a skill or a tool connection." The card is left out when the stored settings cannot be read.

## Capacity limits

The **Capacity limits** card holds the capacity pools and, below them, the limits that this page only shows.

### Capacity pools

A capacity pool limits how many slots the work it matches may use together. This card gives the number of pools, their version, and when and by whom they were last changed. With none it reads "There are no pools". Each pool then has a card named by its id, with its limit, what it covers and, when known, how much is in use.

- **Add a pool**, at the top of **Capacity limits**, asks for a short id, **What it limits** (all work, one repository, or a group's current members together), the number of slots, and what to do when a claim's group is unknown: refuse the claim or count it in the pool anyway. An id that already names a pool covering something else is refused. If it covers the same thing, that pool is changed.
- **Change the limit** sets a new limit and the unknown-group choice. Raising a limit is listed as a weaker rule.
- **Remove** takes the pool away, which is also listed as a weaker rule. When other pools remain, the sheet says "This pool no longer limits that work together. The remaining pools and the worker limit still apply to it." For the last pool it says "No pool limits that work together any more. The worker limit and each model's slots still apply." The preview from `forgecommand limits remove-pool` says the same in both cases. A review lists each weaker rule with its place and what changes, for example "This weakens a rule in the capacity pools: the capacity pool example-pool (limit 1) is removed."
- A pool's card and its sheets say "1 slot" for a limit of one.

Each change is reviewed and confirmed in a [confirm sheet](#confirm-sheets). It applies to the next claim, and work that is running keeps running. A limit of 0 stops all new work the pool matches until you raise it. The **Policies and retry rules** card also shows the pools' version, under **Enforced**, and their changes under **History**. On the command line: `forgecommand limits show`, `forgecommand limits set-pool` and `forgecommand limits remove-pool`. `set-pool` takes the pool id and the limit, and one of `--all`, `--repository ID` or `--group ID` to say what the pool covers, for example `forgecommand limits set-pool example-pool 3 --group example-group`. `--on-unknown refuse` or `match` sets what the pool does with work whose details are unknown.

### Limits changed elsewhere

This card shows the worker limit, the model server slots and how many pieces of work each machine runs at a time. A value the page does not have reads "not known". It has no buttons. These limits apply whether or not there are capacity pools.

- Worker limit: on the [Settings](#settings) card, use **Change** under "Workers at the same time". Or run `forgecommand setup setting worker_limit --set VALUE`, then confirm it with the digest it prints. No restart is needed; the controller uses the new value once no worker is running.
- A machine's concurrency: change the machine's manifest and import it again with `forgecommand machine import --manifest machine.json --actor operator --reason "new concurrency"`.
- Model server slots: on the Settings card, use **Change** under "Model requests at the same time", or run `forgecommand setup setting inference_slots --set VALUE`. A model server that has its own slot count keeps that count, and the page cannot change it.

## Connected machines

The **Connected machines** card lists machines and enrollment codes. **Create an enrollment code** makes a one-time code. A waiting code offers **Revoke the code**. A machine offers **Approve** (or **Approve again** after a failed test job), **Refuse**, **Revoke** and **Declare its work lost**. Each machine that can take work also carries one line, and what it says depends on that machine: its skills, its tool connections and its shared folders. A machine marked managed gets skill text once its worker reports skills; a machine not marked managed, an older worker that does not report skills, and a flagged machine get none, so a step with a skill waits for or runs on the controller machine. Tool connections stay on the controller machine, and a step that needs one waits for it. A managed machine whose worker reports folders gets a read-only copy of a shared folder when the folder allows remote use. Otherwise, and on any other machine, a step that needs a shared folder waits for the controller machine, and stops before it starts if the controller machine cannot take it. An older controller does not send the facts for each machine, so the line keeps the same words for every machine, the general paragraph of earlier releases. The line names the skills that are on, or says none are. A machine that was sent a copy of a shared folder also lists each copy the controller has not seen removed: the folder's name, its files and size, where it is kept (memory or disk) and its state. A copy marked held is one nothing has confirmed gone. When the machine has reported holding a held copy, the card adds a line saying it may still be there and that **Remove copy** is the step to take. A copy the machine has reported it is removing carries a line saying so. **Remove copy** asks the machine to remove it; the machine refuses while the job's processes may still be running, and a request it does not answer within an hour expires and may be asked again. **Write off** removes nothing: it records that you accept the copy may still be there, and asks for a reason. A project's page lists the same copies under each shared directory, by machine and state. See [Machines](machines.md).

### Enrollment codes

This card appears once a code has been made. Its summary counts the codes still waiting for a machine. Each line gives the machine ID, the code's token, its state (active, used, expired or revoked), when it was made and by whom, and how long it is or was valid. The secret code itself is not listed.

**Revoke the code** is offered on an active code. The sheet shows that the code goes from unused to revoked and that no machine can enroll with it after that. If the code was used or revoked in the meantime, the preview says so and blocks the revoke.

With no codes and no machines, the page says that no machine has enrolled and suggests creating a code.

### SSH machines

An SSH machine is one that cannot connect out to the controller, so the controller reaches it over SSH. The card appears when there is at least one. You add such a machine at the workstation with `forgecommand ssh-machine add`.

The card's summary says how many machines there are and how many are not ready. Each machine shows its state, account and address, its SSH session and last contact, its configuration version with the last check and test job, and the steps running and waiting to start. **Technical details** holds the pinned host key and the name of the sign-in key. A machine that is not ready lists each reason and is marked as needing you. A refused or revoked machine is the exception: it cannot be approved, checked, changed or removed, so it is counted as refused or revoked and does not need you. To use that computer again, add it under a new ID. A revoked machine on which steps still count as running does need you, until you use **Declare its work lost** on its other entry. If a machine's stored configuration cannot be read, its entry says configuration unreadable and gives the problem.

This card has no buttons. Each SSH machine also has its own entry further down, among the other machines, and the buttons for approving, refusing or revoking it are there.

### Model services

This card lists the model services that an administrator declared restartable on a remote machine. It appears when at least one is declared. Declaring is done at the workstation with `forgecommand machine service declare`. Each service shows the endpoint it serves, whether the machine's own list allows the restart, the state of the unit if the machine reports it, whether the endpoint is held (it gets no new work), and the latest restart with who asked for it and when.

**Restart** and **Restart now** appear when restarts are turned on, the machine is approved, its own list names the service, and no restart of that service is already in progress. Both open a sheet with an optional reason. **Restart** stops new work going to the endpoint and waits for the running steps to finish. **Restart now** interrupts those steps, and they are started again. After the restart the endpoint gets work again only when the same model comes back and a small test job passes. If that fails, the endpoint stays held, the card shows why and is marked as needing you, and you can ask again.

Restarts are off until someone at the workstation runs `forgecommand settings set remote.service_restarts on`. While they are off, the card says so. The preview blocks a restart, with the reason, when for example the service was restarted less than ten minutes ago or the machine does not report the endpoint. The page cannot cancel a restart that is still waiting; use `forgecommand machine service cancel` at the workstation.

## Identity provider

The **Identity provider** card shows whether sign-in with an identity provider is on, its groups and the return address to register. **Set up** changes the button label, groups, claim, scopes and extra hosts, **Test sign-in** checks it and **Turn off** switches it off. The provider's address, client id and secret location are set only at the workstation. See [Identity provider](identity-provider.md).

## Recent sign-ins and refusals

The **Recent sign-ins and refusals** card lists recent sign-ins. A refused entry offers **Block**.

## Emergency access

The **Emergency access** card says whether the emergency administrator is set up, whether its passphrase is spent and when it was last used. When the last use is not acknowledged, the card says it needs an administrator and offers **Acknowledge**. Acknowledge only when you know who used it and why; if you do not, replace the passphrase on the workstation first. The emergency session cannot acknowledge its own use.

## Certificates

The **Certificates** card lists the certificates the controller issued or trusts for model servers, with their expiry. A certificate that can be renewed from here offers **Renew**, and a pinned one offers **Replace**. See [Look at the certificates](machines.md#look-at-the-certificates).

## Maintenance

The **Maintenance** tab holds three cards: two cleanup jobs and a list of notices about project adds. Every change here opens a preview, and nothing changes until you confirm it in your Admin session. There is nothing to type. The controller decides what a cleanup job covers, and the browser sends it no folder path.

If the controller refuses, the sheet says why. Open the preview again to see the current state, then confirm.

### Finished worker folders

Workers that have ended can leave folders behind. **Preview the clean-up** shows how many would be removed and their size in bytes, names up to twelve of them, and warns how many are kept. A folder is removed only if its worker is provably gone. Each one is checked again just before removal and kept if anything still uses it.

Confirm to remove them. The result says how many folders were removed and kept. If no folder is provably finished, the preview says nothing would be removed. If the folders to be removed change between the preview and your confirmation, the controller refuses the out-of-date preview. The command line equivalent is `forgecommand runners clean`.

### Group links of older projects

A project started before group-follow existed may not follow its repository group. **Preview the links** lists up to twelve such projects with the repositories whose links would be marked as the group's own. Confirm to mark them. The job only adds marks and never unlinks anything.

The preview warns about projects left alone because they cannot be judged safely, for example when their group was made again; link those by hand if needed. If no project needs marks, it says nothing would change. The command line equivalent is `forgecommand work-projects backfill-group-links`.

### Project adds that did not finish

This card holds notices about project adds that need an administrator to look. Most adds that fail leave none, and the person who confirmed the add is told why. A notice appears when the controller starts and finds an add that was cut off, or an added project missing from its list of projects; when a folder was moved or replaced during an add; or when a `.git` folder that ForgeCommand made could not be removed. Waiting notices sit under the card's heading, so you see them while it is closed, and the summary counts them. Each gives the notice text, the project and a time. The Status page reports them too.

Look at whatever the notice names, such as a leftover folder, then select **Acknowledge** and confirm. The notice leaves this card and the Status page, its text stays in the record, and nothing on disk is touched. If someone else already acknowledged it, the preview says there is no notice waiting. With none waiting, the card says no project add notices are waiting.

## When a card needs you

A card that needs a decision shows a short line under its title, headed with the card name and the words needs you, and its tab shows a count. Open the card to see what it wants. Cards also show a one-line summary beside the title, so a problem stays visible while the card is closed.
