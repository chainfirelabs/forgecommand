# Sign in

Open ForgeCommand with a password, a one-time setup code, an access token or an identity provider.

## Ways to sign in

The sign-in page shows one tab for each way to sign in. Use the one your administrator gave you details for. If you installed ForgeCommand yourself and have no account yet, follow [Open the dashboard and sign in for the first time](install.md#open-the-dashboard-and-sign-in-for-the-first-time).

- Password\: your name and your password. This is the usual way.
- Setup code: a one-time code an administrator gives you the first time, or after a reset. You choose your own password with it.
- Access token\: a long secret that belongs to one device. It is kept only for this browser tab.
- Identity provider: this tab appears only when your administrator has set one up. You are sent there to sign in and then brought back. An administrator sets one up with [Sign in through an identity provider](identity-provider.md).

## Sign in with your password

1. Open the address of ForgeCommand. If you are not signed in, you land on the sign-in page.
2. On the Password tab, type your name and your password.
3. Choose Remember this device for 30 days only on a device that is yours and locked when you are away. A remembered sign-in also ends after a week without use. An administrator can make remembered sign-ins shorter, or stop offering the box, with the remembered sign-in setting on the Admin page or `forgecommand setup setting remembered_sign_in_days`; the page then shows the number of days chosen, and a shorter time also applies to sign-ins already remembered. Without it you stay signed in for up to 12 hours and are signed out after 2 hours without use.
4. Select Sign in. You open the Work page, or the page you were trying to reach.
5. If your account has an authenticator app, the page asks instead for the 6-digit code the app shows, and the cursor is already in the code field. Your password stays filled in, so type only the code, then select Sign in.

> **Note:** A wrong name and a wrong password get the same answer, so the page never tells anyone which one was wrong. After five wrong tries in a row from one device the page makes that device wait 10 seconds, then 30, 60, 120 and at most 5 minutes (nothing is blocked for good). One or two wrong guesses never make anyone else wait. Once three tries for an account failed within the last two minutes, from any devices, every device waits for that account, the ones that sent them included, until two quiet minutes pass. While you wait, even the right password is not checked; waiting is all that is needed, or an administrator can give you a setup code (`forgecommand account setup-code NAME`). A successful sign-in clears that device's count of wrong tries for the account.

The controller stores passwords only as salted hashes. Each sign-in is a device of your account. It can do what your account may do, and an administrator can end it at any time. The sign-in page keeps nothing in a cookie.

## Password rules

A password has 12 to 256 characters. It cannot be your account name, cannot contain control characters such as a tab or a line break, and cannot be on the list of common passwords that comes with ForgeCommand. It is also refused when it repeats the same few characters or is only a simple run of digits. The page says which rule a refused password broke.

## Show your password

Each password field has an eye button named Show password. Select it to see what you typed, and it then reads Hide password. A shown password goes back to hidden when you send the form or leave the page. The button changes how the field looks and never what it holds.

## Sign in with a setup code

1. Open the Setup code tab (its panel is headed Set up with a code). If you followed a setup link, the code is already filled in.
2. Enter the setup code. It works once, for 24 hours.
3. Choose a password of at least 12 characters and type it again. Three or four unrelated words joined together are easy to remember and hard to guess.
4. If your account asks for an authenticator code, enter it too.
5. To stay signed in on this device, choose Remember this device for 30 days only on a device that is yours (the choice is the same as on the Password tab).
6. Select Choose the password and sign in.

## Set up with a code

This card is on the Setup code tab, under the words FIRST TIME OR RESET, and its button is **Choose the password and sign in**. [Sign in with a setup code](#sign-in-with-a-setup-code) has the steps.

If the two passwords differ, the card says so and nothing is sent. If your account needs an authenticator code, the card keeps the password you chose and shows a field for the code. If the controller refuses what you sent, the setup code stays filled in and you type both passwords again.

## Sign in with your identity provider

This card appears only when an administrator has set up an identity provider. Its tab, Identity provider, is then already selected, unless you opened a setup link or a device link, or had already chosen another tab.

The card has one button, which starts with Sign in with and ends with the name set for the provider. It sends you to the provider to sign in. You come back to the page you were trying to reach, or to Work. The sign-in lasts up to 12 hours and ends after 2 hours without use.

A sign-in that fails is reported on the sign-in page, for example when the provider did not complete it or when it was not started in this browser tab. Start it again, or use your password. See [Problems](identity-provider.md#problems) for other messages.

## Use an access token

1. Open the Access token tab.
2. Paste the token and select Use this token.
3. The token stays in this browser tab only. Closing the tab forgets it.

An access token has no Sign out button, because an administrator revokes a token.

## Use an access token instead

This card is on the Access token tab. It has one field, Access token, and the button **Use this token**. [Use an access token](#use-an-access-token) has the steps.

The sign-in page does not check the token. It replaces any sign-in this tab was holding, including one remembered in this browser, and opens the next page, which sends the token to the controller. A device link fills in the field for you, but nothing uses the token until you select the button. Select it only if you asked for the link.

## Projects need sign-in

The read-only view on the controller's own machine shows this page when you open Work, a project, a message or the sign-in page there. That address cannot sign anyone in, so the page has no form. Opening it changes nothing.

## Sign in at a signed-in address to see your projects

This card tells you where to go. When the controller can name its signed-in address, the card shows it as a link you can open, and you sign in there with your account. Otherwise it says your administrator can tell you the address. Its link, Open the Status page, shows the controller's status, which the read-only view does have.

## For the Work page and scripts

A browser shows this page when it opens an address under `/api/v1/` without a sign-in. Those addresses answer the dashboard and scripts, which send a sign-in with every request. Opening one changes nothing.

## Your browser did not send a sign-in

Its first link, Open the Work page, shows your requests, plans and results. If the Work page asks who you are, the second link, Go to the sign-in page, opens the sign-in form. The read-only view has no sign-in, so the page leaves that link out there.

## Nothing at this address

The read-only view shows this page when a browser opens an address under `/api/v1/` that nothing serves. Opening it changes nothing.

## This controller does not serve this address

The address may be mistyped or out of date. Its link, Open the Work page, shows your requests, plans and results.

## Add it to your phone's home screen

ForgeCommand serves a web app manifest, so a phone browser that supports adding a page to the home screen can add it. Use your browser's own menu for that; the steps differ by browser. The app is named ForgeCommand, opens on the Work page, and is set to open in its own window without the browser bars. It is the same web page, so you sign in as usual. It has no offline mode, so it works only while your phone can reach the controller.

## Sign out

Select Sign out at the bottom of the sidebar. It ends this sign-in and returns you to the sign-in page. Your other devices stay signed in until you end them on the Account page.

## Emergency sign-in

The emergency administrator is the sign-in of last resort, for when nobody can sign in any other way: every administrator has lost their password, or the identity provider is down. The passphrase works only in a browser on the machine that runs ForgeCommand (in a container or Kubernetes, use a one-time emergency link, below). The controller refuses it from any other machine, through a proxy, and under any address other than the machine's own loopback address or localhost. See [What only the command line does](administer-from-the-cli.md#what-only-the-command-line-does).

Set it up once, before you need it, at the command line of the controller's machine. It shows a long passphrase once and keeps only a hash of it. Store the passphrase offline: on paper in a safe place, or in a password manager that is not on this machine.

```bash
forgecommand admin emergency init --no-qr --yes
```

Without `--yes` the command says what it will do and asks first. Leave out `--no-qr` to see the passphrase as a QR code as well. The command also prints the address to open. Check that the emergency administrator is ready:

```bash
forgecommand admin emergency status
```

To sign in:

1. On the controller's machine, open the address the setup command printed in a browser: the Admin page at the machine's own loopback address. On the sign-in page there, Emergency sign-in opens the same page.
2. In the Emergency sign-in panel, enter the passphrase and select Sign in as the emergency administrator.
3. Fix what locked everyone out, for example set a new password for an administrator. The session ends after 15 minutes without a request, and after 60 minutes in all.

A passphrase works once. As soon as it is used it is spent, and every use shows a red notice on the Status page. When you are done, set a new passphrase and store it offline again:

```bash
forgecommand admin emergency rotate --no-qr --yes
```

Then check the sign-in activity on the Admin page, and acknowledge the use so the notice goes away. The use stays in the audit trail:

```bash
forgecommand admin emergency acknowledge --yes
```

In a container or Kubernetes install, the browser reaches ForgeCommand through a published port or a port-forward, so it is not "the machine itself" and the passphrase sign-in above cannot be used. Instead, someone who can run a command inside the controller's container or pod (and so already holds the machine's authority) issues a one-time emergency sign-in link. The command does not need the passphrase to be set up and does not change it. Nothing reachable over the network can issue a link.

In a container install:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint admin emergency link --origin "$DASHBOARD_ADDRESS"
```

In a Kubernetes install, with `NAMESPACE` set as in the Kubernetes install guide:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint admin emergency link --origin "$DASHBOARD_ADDRESS" --yes
```

The browser must be able to reach the signed-in listener first: in Kubernetes it starts only once an access token exists (see the sign-in step of the Kubernetes install guide), and a port-forward must use the listener's own port on both sides, bound to the machine's loopback address (`kubectl port-forward -n "$NAMESPACE" --address localhost service/forgecommand-api LISTENER_PORT:LISTENER_PORT`).

The command shows what it will do and asks first (`--yes` skips the question; without a terminal, as in `kubectl exec` with no `-it`, `--yes` is required). It prints the link once, with the time it stops working, and keeps only a digest of it:

- The link works once and for 10 minutes by default (`--minutes 1` to `30`). A new link replaces an unused one.
- `--origin` is the address people open the dashboard at, with its scheme (`DASHBOARD_ADDRESS` above stands for it). It must be an address the controller was set up to serve (to add one: `forgecommand setup setting api_allow_origins --add DASHBOARD_ADDRESS`), or the machine's own loopback address (for example through a `kubectl port-forward`); any other address is refused, because the link carries the secret, and so is plain `http` to another machine. Without `--origin` the command uses an address the controller was started for, and otherwise prints the secret alone.
- Open the link in a browser. The sign-in page reads the part after `#` (which a browser never sends), clears it from the address bar, spends it, and opens the Admin page as the emergency administrator. With the secret alone, open the controller's sign-in page, choose "Have a one-time emergency link?" and paste it.
- The session has exactly the limits of the passphrase sign-in: admin changes only, 15 minutes without a request, 60 minutes in all, one at a time. Replacing the emergency passphrase ends it.
- A link that was used, replaced or has expired is refused with one message and no detail; repeated wrong links make further wrong attempts wait, but a good link is never made to wait.

Every use is recorded (`EMERGENCY_LINK_ISSUED`, `EMERGENCY_LINK_USED`) and shows the red notice on Status until an administrator runs `forgecommand admin emergency acknowledge`. `forgecommand admin emergency status` says whether a link is outstanding and when it expires, never the link.

## If something goes wrong

- The page says `That name and password were not accepted.` The page does not say which one was wrong. Check both. If you have not chosen a password yet, use the one-time setup code an administrator gave you.
- The page says `Too many sign-in attempts failed in a row, so no attempt is checked for the next` some seconds. Nothing is blocked for good. Wait, then try again. The failed attempts may not have been yours, and your password is unchanged. If you have lost the password, ask an administrator for a setup code.
- The page says `Many sign-ins are being checked at once, so this one was not.` Wait a few seconds and try again.
- A setup code is refused with `That setup code was not accepted.` It may be mistyped, already used, replaced by a newer one, or older than 24 hours. Ask an administrator for a new one.
- The setup page says `This account has an authenticator.` The setup code has not been used up. Enter the 6-digit code from your authenticator app as well, then select Choose the password and sign in.
- The page says `That code was not accepted.` Check that the app shows the code for ForgeCommand and that your device's clock is right. A code works once, so wait for the next one.
- A setup code is refused with `is not active, so the setup code cannot be used.` The account is disabled. An administrator can enable it again.
- The page says an account signs in through the identity provider, so it has no password and no setup code. Use the Identity provider tab. [Problems](identity-provider.md#problems) covers failures there.
- The page says `This sign-in ended because it reached its time limit` or `was idle too long`. Sign in again. The sign-in limits are in [Sign in with your password](#sign-in-with-your-password).
- The page says `This sign-in has ended. Sign in again.` Sign in again.
- The emergency page says `No emergency administrator is set up on this workstation.` Set it up at the controller's command line with `forgecommand admin emergency init`.
- The emergency page says `The emergency passphrase was already used, so it is spent.` On the controller's command line, run `forgecommand admin emergency rotate` to set a new one.
- The emergency page says `That passphrase was not accepted.` Check it against the copy you stored offline. Letters and digits only, capitals or not, dashes optional.
- An emergency link says `That emergency link is not valid: it was used, replaced or expired.` Ask someone who can run commands in the controller's container to issue a new one with `forgecommand admin emergency link`.
