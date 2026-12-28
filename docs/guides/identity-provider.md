# Sign in through an identity provider

Let people sign in to ForgeCommand through an OpenID Connect identity provider that you run: on this machine, on your network, or inside an air-gapped site.

## Before you start

Sign-in through a provider is optional and off by default. It is added to the other ways in and never replaces them: password sign-in, access tokens and the emergency administrator work whether it is on or off. These steps run at the machine that runs the controller, as the user who runs it. The provider's address, the client id, where the secret is read from and the certificate authority file decide where the client secret is sent, so they are set only here and never from the Admin page. This guide covers a source or workstation install. It names no particular provider.

## What to set up at the provider

Create one client for ForgeCommand at the provider. Each product that shares the provider is its own client with its own secret. Use these settings:

| Setting | Value |
| --- | --- |
| Client type | Confidential: the client has a secret that the controller sends, never the browser. |
| Flow | Authorization code. The implicit flow and password grants are not used. |
| PKCE | S256 required. The controller always sends it and refuses a provider that does not offer it. |
| Client authentication at the token endpoint | A client secret, in the HTTP Authorization header or in the body (`client_secret_basic` or `client_secret_post`). Key-based client authentication is not supported. |
| Return address | The dashboard address followed by `/sign-in`, for example `https://forge.example.test/sign-in`. Register it exactly, once for each dashboard address. |
| Scopes | `openid`, `email`, `profile`, and a scope that adds the groups claim. The default scope for it is `groups`. |
| Groups | A claim in the ID token (or in the user-info answer) that lists the person's groups as strings. The default claim name is `groups`; `--groups-claim` on `configure` changes it. |
| Discovery | The provider publishes `/.well-known/openid-configuration` at its issuer address, and the `issuer` in it equals the address you give ForgeCommand exactly, including a final slash if there is one. |

The controller makes the calls to the token endpoint, so the provider must be reachable over HTTPS from the controller's machine. The person's browser must reach the provider too, to sign in there. The provider's certificate must be one the controller can verify; a private certificate authority is covered below.

The controller prints a return address only for a dashboard address it has been told to allow. Give the address the browser shows, as `scheme://host[:port]` with no path, for example `https://forge.example.test`. A final `/` that a browser adds is taken off for you; any other path is refused, and the refusal shows what to type. The command shows the change and prints the command that confirms it; run that one, giving the digest it prints:

```bash
forgecommand setup setting api_allow_origins --add "<dashboard-address>"
```

```bash
forgecommand setup setting api_allow_origins --add "<dashboard-address>" --confirm "<plan-digest>"
```

You can also add the address on the Admin page, on the Settings card under "Dashboard addresses behind a proxy". It applies at once, with no restart. The return address to register is the address you allowed followed by `/sign-in`, for example `https://forge.example.test/sign-in`. Once sign-in through a provider is set up, `sign-in oidc show`, `configure` and `test` print it with the words "Register this return address", so you can check it matches. Before it is set up, `show` prints the directory for the secret and certificate files:

```bash
forgecommand sign-in oidc show
```

Create a local administrator account first, so that someone can always sign in and fix a provider that is down. See [Administer from the command line](administer-from-the-cli.md#create-accounts-for-people).

## Put the client secret in place

The client secret never goes into ForgeCommand's settings, is never typed into a command and is never printed. The controller reads it from a file each time it uses it, so rotating the secret needs no restart. The file must sit directly inside the controller's private directory for this, which `sign-in oidc show` prints as the secret directory. It must belong to the controller's user, have mode 600 and not be a symbolic link.

Name the secret's file with `--from`. The file must be a plain file (not a link) that only you can read and write (`chmod 600 client-secret.txt`); otherwise the command refuses and stores nothing. It makes the private directory if it is missing (mode 700), writes the file with mode 600, checks it the way the controller will and prints where it put it. Run it as the controller's user, where the file the provider gave you is, here named `client-secret.txt`. Scripts can send the secret on standard input instead, and at a terminal with no `--from` it asks for the secret without showing it:

```bash
forgecommand sign-in oidc secret set --from client-secret.txt
```

The secret itself is never an argument of the command (only the file's name is), so it never appears in a process list or in your shell history, and it is never printed or logged. An empty file, one that is not text or one longer than 4096 bytes is refused and changes nothing. To rotate the secret, run the same command with the new file, then run the test in the next section. A running controller reads the new secret the next time it uses it. If the saved setting reads the secret from a systemd credential, the command says so: the file is not used until you run `configure` with `--secret "file:<secret-directory>/client-secret"`.

A provider on your own network usually has a certificate signed by your own authority. Place that authority's certificate, a PEM file, the same way (the file must not be writable by others). The command refuses anything that is not a certificate it can load, and writes the file with mode 644, which is right because a file here must not be writable by anyone else:

```bash
forgecommand sign-in oidc ca set --from provider-ca.pem
```

When you name a certificate authority file, that authority alone is trusted for this provider. The system's own list is not added, so a certificate from any other authority is refused. The file is read once, through its checks, each time it is used. Replacing it changes nothing until the next use. The file may also sit under a system certificate directory (`/etc/ssl/`, `/etc/pki/`, `/etc/ca-certificates/`, `/usr/share/ca-certificates/` or `/usr/local/share/ca-certificates/`). It must be a regular file, not a link, of at most 1 MiB, owned by root or by the controller's user, with at least one certificate in it.

## Configure and test

The command tests the settings first, then shows what will change and asks `y/N`. It reads the secret, checks the certificate authority file, fetches the provider's settings over TLS and sends the provider one made-up code to confirm that it accepts this client. A setting that does not pass is not saved.

```bash not-tested=needs-identity-provider
forgecommand sign-in oidc configure --issuer "<provider-address>" --client-id "<client-id>" --secret "file:<secret-directory>/client-secret" --ca-file "<secret-directory>/provider-ca.pem" --admin-group "<admin-group>" --operator-group "<operator-group>" --label "<button-label>"
```

The test runs inside a running controller when one was started with `--control-socket`. Without one, a `file:` secret is tested from the command line. Leave out `--ca-file` for a provider whose certificate the system already trusts. Give only the flags you want to change on a later run; the rest stay as they were, until sign-in is turned off. `--extra-host` adds another host the controller may contact for this provider. By default only the issuer's host is allowed. It takes a name with an optional port, or an IPv6 address in brackets such as `[fd00::10]:8443`.

The issuer may be a name that resolves on your network or an address. The controller looks the host up once per request, checks every address the answer holds and connects to exactly those. A loopback address and the private ranges are allowed: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, the shared address space `100.64.0.0/10` and IPv6 unique-local `fc00::/7`. A link-local address, where cloud metadata services live, is refused, and so are unspecified, multicast, broadcast and reserved addresses. An IPv4 address carried inside an IPv6 one is judged as the IPv4 address. If any address is refused, nothing is sent. A request has 5 seconds to connect and 10 seconds in all, answers are limited to 1 MiB, and a redirect to another host is refused.

Check the setting again at any time, for example after you rotate the secret. This one contacts the provider:

```bash not-tested=needs-identity-provider
forgecommand sign-in oidc test
```

Then check that someone in an allowed group can sign in, before you rely on it. The sign-in page now shows an Identity provider tab, and the button on it carries your label. Sign in with it as a person in an allowed group and as a person in none, who is refused with a plain message.

## Check it with doctor

`forgecommand doctor` includes a `sign_in.oidc` check. It is read-only. It reads the stored setting and the certificate authority file and does not contact the provider, so a provider that is down does not change it. It never shows a secret, a token, a client id, a group name or a full address, only the issuer's host name.

```bash
forgecommand doctor
```

With a provider set up, its line looks like this. It reads degraded, with the reason after it, when the certificate authority file fails its checks:

```text
- Identity provider sign-in: Sign-in through an identity provider at id.example.test is set up; certificate authority file: passes its checks; the provider was not contacted; last provider sign-in: none yet. [sign_in.oidc]
```

For a program to read, add `--json`. The check is one entry of `checks`, with these fields in `evidence`:

```bash
forgecommand doctor --json
```

| Field | Meaning |
| --- | --- |
| `configured` | `true` when a provider is set up. When it is `false`, the check says so and has no other field. |
| `issuer_host` | The issuer's host name or address, without the scheme, port or path. |
| `ca_file` | `none configured`, `passes its checks`, or `refused`. When refused, `ca_problem` says why. |
| `ca_problem` | Why the file is refused, or `null`. |
| `discovery` | Always `not checked`. Only `forgecommand sign-in oidc test` contacts the provider. |
| `last_sign_in_at` | The time of the newest provider sign-in, or `null` if there has been none. |

## Map groups to roles

A provider group becomes a role in ForgeCommand. `--admin-group` names the groups whose members become Admin, and `--operator-group` names those who become Operator. Repeat a flag for several groups, and name at least one group. When you give a flag again, the groups you give replace the earlier ones for that role.

```bash not-tested=needs-identity-provider
forgecommand sign-in oidc configure --admin-group "<admin-group>" --operator-group "<operator-group>"
```

- Matching is exact and case-sensitive, never by prefix or part of a name.
- A person in both an admin group and an operator group is an Admin. A person in neither is refused, with a plain message.
- The role is read from the groups at every sign-in. A person removed from a mapped group at the provider is refused at their next provider sign-in and their provider sign-ins end. A session can last up to 12 hours, so to cut someone off at once, block the account on the Admin page.
- A provider account has no ForgeCommand password and no setup code, and its role cannot be set here. Access to projects is given inside ForgeCommand, as for any account.
- The first time a person signs in, an account is created and tied to the provider's issuer and subject. It is never joined to a local account that happens to have the same name.
- Permissions stay in ForgeCommand. Being allowed into another product through the same provider gives no access here.

## Turn it off

To stop provider sign-in at once, run this at a terminal. It shows what it will do and asks `y/N`; add `--yes` in a script. Everyone who signed in through the provider is signed out, their accounts stay, and the other ways to sign in are unchanged. The provider's settings are removed, so turning it on again takes the full command in the configure section, with every flag. On a controller where it is already off, it says so and changes nothing:

```bash
forgecommand sign-in oidc disable
```

## When the provider is down

A provider that stops answering, or whose certificate expires, blocks nobody else.

- Password sign-in, access tokens and the emergency administrator keep working, unchanged. See [Sign in](sign-in.md#emergency-sign-in) for the last one.
- People already signed in through the provider stay signed in until their session ends, at most 12 hours, or 2 hours without use.
- A person who selects the provider button is told that the provider could not be reached and to try again in a moment. A failure on the provider's side never delays a password sign-in.
- To stop offering the button while you fix the provider, turn the sign-in off as in the section above, then run the full `forgecommand sign-in oidc configure` command again, with every flag, when it is back.

Nothing in the flow needs the internet. The controller talks only to the issuer's host and the hosts you listed, with no proxy.

## Sign out

Signing out of ForgeCommand ends only the ForgeCommand session of that browser. It does not sign the person out of the provider or of the other products that share it. If the person returns to the sign-in page and selects the provider button while still signed in at the provider, they are signed in again without a password. On a shared computer, sign out at the provider too.

## Problems

Start with `forgecommand doctor`, then `forgecommand sign-in oidc test`. Each message below is the wording a person or the command shows. The detail, which names the failing host or file and never a secret, is in the controller log and in the sign-in activity on the Admin page.

| What you see | What it means and what to do |
| --- | --- |
| The identity provider could not be reached. | The name did not resolve, or the connection was refused. Check that the controller's machine can reach the issuer's host and port. |
| The identity provider took too long to answer. | It did not finish within 10 seconds. Check the provider's load and the network between the machines. |
| The identity provider's certificate was not accepted, so nothing was sent. | The certificate does not match the host name, has expired, or was not signed by the trusted authority. For a private authority, give the right `--ca-file`. A different authority is never trusted when one is set. |
| The identity provider's certificate authority file is not in an allowed place. | Send it with `forgecommand sign-in oidc ca set --from provider-ca.pem`, then configure again with the path it prints. |
| The identity provider's certificate authority file is not safe to trust. | It is a link, is writable by others, belongs to someone else, is larger than 1 MiB or holds no certificate. Send a plain PEM file again with `forgecommand sign-in oidc ca set --from provider-ca.pem`. |
| The identity provider's address leads somewhere the controller will not connect to. | The host leads to a link-local, unspecified, multicast or reserved address. Use a loopback or private address, or fix the name's records. |
| The identity provider sent an address on a host this setting does not allow. | Discovery pointed to a host that is neither the issuer's nor one given with `--extra-host`. Add it if you trust it. |
| The identity provider says it is a different provider than the one set up. | The `issuer` in the provider's discovery document differs from the one you gave. Give it exactly as the provider publishes it. |
| The identity provider did not accept this controller's client id or secret. | The client id or secret is wrong, or the client is not a confidential client. Check the client at the provider and the file you copied. |
| The identity provider's client secret cannot be read. | The file is missing, not private, too large or empty. The controller log names the file and what is wrong. |
| The identity provider did not accept the sign-in code. | The code was used or expired, or the return address does not match the one registered. Start again from the sign-in page. |
| This sign-in was not started in this browser tab. | The way back opened in another tab or browser than the one that started it. Start again and finish in the same tab. |
| Your account there is not in a group that may use ForgeCommand. | The person is in no mapped group. Add them to one, or map their group. Group names are exact. |
| ForgeCommand has no accounts yet. | A first administrator must be created at the machine before anyone can sign in through a provider. |

## What this guide does not cover

- A client secret supplied as a systemd credential. No command sets one up, so this guide leaves it out.
- Checking the ID token's signature against the provider's published keys. Today the token is accepted because it arrives directly from the token endpoint over a verified TLS connection to an authenticated client, as OpenID Connect allows.
- Signing out at the provider, and back-channel logout.
- A configurable clock skew and audience list. The skew is two minutes and the audience must contain the client id.
- Any other flow than a confidential client with the authorization code and PKCE.
