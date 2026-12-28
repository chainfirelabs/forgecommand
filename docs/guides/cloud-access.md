# Turn cloud access on and off

Use this page to control whether ForgeCommand may send work to a cloud service, to choose which repositories may use it, and to store the key a hosted API needs.

## What cloud access means

A cloud connection is either an agent command-line tool signed in with your own account, or a hosted API that is called with a stored key. A model server on this machine or on your private network is not a cloud connection.

Cloud access is off by default. A new install has cloud connections off, the air-gapped lock off and no repository granted, so every repository is local-only. When a repository is local-only, planning and review use the local route, a person decides work of high or critical risk, and nothing reviews its own work.

Three things must all hold before a repository may use the cloud:

- cloud connections are on;
- the air-gapped lock is off;
- the repository has been granted cloud access.

If any one of them does not hold, or if ForgeCommand cannot read the setting, the answer is no cloud. Granting a repository never turns cloud connections on, and turning them off keeps the grants but makes them have no effect.

Each of the commands below shows what it will change and asks you to type y or n. Add `--yes` to skip the question in a script; the change is still printed.

## See the current state

Show the settings, their version, and which repositories may use cloud connections:

```bash
forgecommand settings show
```

List every repository and whether it may use cloud connections:

```bash
forgecommand repo cloud list
```

## Turn cloud connections on or off

Turning cloud connections on does not send anything by itself. It only allows the repositories you have granted to use the cloud. Give a reason if you want one in the history:

```bash
forgecommand settings set cloud.connections on --reason "try a hosted API" --yes
```

Turn them off again, for every repository at once:

```bash
forgecommand settings set cloud.connections off --yes
```

## Lock it off

The air-gapped lock is stronger than the connections setting. While it is on, no repository can use the cloud, whatever else is set. Turning it on also turns cloud connections off in the same step, and they cannot be turned on while the lock is set. Turn it on:

```bash
forgecommand settings set cloud.air_gapped_lock true --yes
```

Remove the lock again:

```bash
forgecommand settings set cloud.air_gapped_lock false --yes
```

## Let a repository use the cloud

Use the repository's id as `forgecommand repo list` shows it. A grant has an effect only while cloud connections are on and the lock is off:

```bash
forgecommand repo cloud grant "<project-id>" --yes
```

Make it local-only again:

```bash
forgecommand repo cloud revoke "<project-id>" --yes
```

A person who adds a project on the Work page and may allow cloud use can do it in the same sheet. The plan for Add a project shows a box, Use cloud access for this project. Ticking it turns cloud access on right after the add, in the same confirm, with the same grant record and audit row as the Admin page. A person who may not allow cloud use can tick it too, but only an administrator grants cloud access. The sheet then says: "An administrator was told you asked for cloud access; the project works on this machine now."

When a member asks this way, the controller adds one notice to the Maintenance tab of the Admin page (under Project add notices). It names who asked, which project and on what day. It has two buttons. Open cloud access for this project opens the same grant preview as the Repositories line of the Cloud card, with the same record and audit row as any other grant; nothing is granted until you confirm it there. Dismiss closes the notice and grants nothing. While a notice for a project is open, a second wish for that project adds no second notice. Dismissing it leaves one audit row, and the project stays local-only unless you grant it.

## Cloud access for your projects

The control is on the project itself. In a project's view, under the project's name, a line reads Cloud access: on or Cloud access: off, with one button, Turn cloud access on or Turn cloud access off. On the Work start screen, once you pick a repository under Options for this request, the same line appears just above Options with the repository's name. Both buttons open the same sheet and make the same record as the list described next.

If you may not turn access on, the line gives no button. It says that an administrator, or a person with approve access to the project, can turn it on. While cloud connections are off or locked, it says they are not on, so access cannot be turned on now.

You can also change one repository's access from the list at the bottom of Options for this request on the Work start screen. It is shown when your sign-in may send work and there is at least one project to list. A line says whether cloud connections are on, off or locked by the air-gapped lock.

Choose a project under Project to see whether its cloud access is on or off. A project can read off while requests that were allowed cloud can still use it, and the list says so.

- Turn cloud access on appears for a project without access, when cloud connections are on and you may grant it. That takes the approve level on the repository, or an administrator.
- Turn cloud access off appears when there is access to take away. The right to ask for work in the project is enough, as is being an administrator. It stops later cloud calls by unfinished requests in the project, other people's included. Nothing is canceled, and turning access on again does not revive their permission.

Either button opens a sheet that lists what will change, and you confirm there. If the change is blocked, the page says why and nothing is done.

While cloud connections are on, the list holds projects you may grant that had work in the last 30 days or have access, plus projects where you can still turn it off. While they are off or locked, only projects where you can turn it off are listed.

## Choose the default for new projects

The default is local. To let new projects start with cloud planning and review chosen, set it to cloud; this still has no effect while cloud connections are off or locked. The new-project default checks the choice for a request that would make a new project. A repository that already has cloud access, or a group whose every repository has it, is checked whatever this default says; the person can uncheck it for one request:

```bash
forgecommand settings set cloud.new_projects_default cloud --yes
```

Set it back to local:

```bash
forgecommand settings set cloud.new_projects_default local --yes
```

## Store a key

A hosted API needs a key. The key's value is never typed on the command line and never shown again. ForgeCommand asks for it at a hidden prompt, where nothing you type appears on the screen, or reads it from what you pipe in. Give the key a short name and the host it may be sent to; the key is refused for any other host:

```bash not-tested=needs-person
forgecommand secrets add hosted-one --source encrypted --host api.example.test
```

For a script, pipe the value into the same command instead of typing it, and add `--yes` because there is no terminal to ask. Read the value from a protected file or a secret store, so it never appears in your shell history or on the command line. `--expires YYYY-MM-DD` records the key's stated expiry. The source is where the value lives: `encrypted` (kept encrypted in the controller's database), `systemd` (a credential of the controller's service) or `openbao` (read from a key store).

List the stored keys. This shows names, hosts, status and users, never a value:

```bash
forgecommand secrets list
```

Add a hosted API connection that uses the key. The address must be `https` and on the host the key is bound to, and the `--api` choice names which kind of API it speaks (`openai-chat`, `anthropic-messages` or `google-gemini`). Adding the connection does not contact the provider:

```bash
forgecommand models add hosted-one --kind hosted-api --api openai-chat --base-url "https://api.example.test/v1" --key hosted-one --model "<model-name>" --yes
```

## Rotate, test and remove a key

Rotating and testing a key that a hosted connection uses need cloud connections on and the lock off ([Turn cloud connections on or off](#turn-cloud-connections-on-or-off)). While cloud is off, testing reports "cloud connections are off, so the provider was not asked and nothing was sent", and rotating refuses and changes nothing. A key that only SSH machines use is checked either way, because no provider is involved.

Rotating puts in a new value, proves it with one small call for each connection that uses the key, and only then switches it in. A failed proof changes nothing:

```bash not-tested=needs-person
forgecommand secrets rotate hosted-one --yes
```

Test a key. This reads it now and asks each connection's provider for its model list; no prompt is sent:

```bash not-tested=needs-model-endpoint
forgecommand secrets test hosted-one
```

A key cannot be removed while a connection uses it, so remove the connection first:

```bash
forgecommand models remove hosted-one --yes
```

Then remove the key and wipe its value:

```bash
forgecommand secrets remove hosted-one --yes
```

## What leaves the machine

With cloud off, nothing is sent to a cloud service for your repositories. With cloud on, only a repository that you granted may use a cloud connection, and then the planning and review requests for that repository go to that connection's provider, which is a service outside your control. A stored key is sent only to the hosts you bound it to.

A security assessment that is already running on its own service keeps going when you turn cloud off: this machine still checks on it and collects its result, and a person can still stop it. No request body or project data is sent for that check. Turning cloud connections off for everyone, or turning the air-gapped lock on, stops that too.

## See the history

Every change to these settings is a numbered version with who made it and why. List the latest ten:

```bash
forgecommand settings history
```

## If something goes wrong

- Turning cloud connections on is refused with `The air-gapped lock is on, so cloud connections stay off and cannot be turned on. Nothing was changed.` Remove the lock first, with `forgecommand settings set cloud.air_gapped_lock false` on the controller's computer, if you mean to. Then turn the connections on again.
- A grant or revoke says `is not a repository id`, and says the ids are shown by `forgecommand repo list`. Nothing was changed. You gave something that is not a repository id. Run `forgecommand repo list`, which only reads, and copy the id from it.
- A repository is granted but still has no cloud. A grant has no effect while cloud connections are off or the lock is on. `forgecommand repo cloud list` shows `granted, inactive: cloud connections are off` or `granted, inactive: the air-gapped lock is on`. Fix the setting it names.
- Testing a key says `cloud connections are off, so the provider was not asked and nothing was sent`, or the same with `the air-gapped lock is on`. Nothing was sent. Turn cloud connections on, with the lock off, then test again. Rotating refuses in the same case and changes nothing.
- Rotating a key says `The new value for ... was not switched in, because it failed its check`. The old key is still the one in use. Check the new key with the provider, then run the rotate command again.
- A test says `The provider refused the stored key`. The provider no longer accepts the stored value. Run `forgecommand secrets rotate` with the key's name to put in a new one.
- A connection refuses a key with `may not be sent to` a host, or `is bound to ... not to` a host. The key is bound to other hosts, and it is never sent anywhere else. Connect to one of the hosts it names, or enter the key again for the new host with `forgecommand secrets rotate NAME --host HOST`.
- Adding a hosted connection says `The address ... is not allowed.` A hosted API needs an `https://` address with a host name, and no user name, query or fragment. Correct the `--base-url` and run the command again. Nothing was changed.
- Removing a key says `The stored key ... is used by ..., so it was not removed.` Nothing was changed. Move the connections it names to another key, or remove them as [Rotate, test and remove a key](#rotate-test-and-remove-a-key) shows, then remove the key again.
