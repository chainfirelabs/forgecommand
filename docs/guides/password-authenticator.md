# Change your password and authenticator

Change your password, turn an authenticator app on or off, and end other sign-ins.

## Your account

The Account page holds your sign-in, password and preferences. It has cards for your user account, your password, your authenticator, your browser sign-ins and how Enter behaves in Work. Select Refresh to read them again.

If the page needs you to sign in, it offers a password sign-in or a field for an access token, which is kept only for this browser tab. If your account changed while you were looking, a change you send can be refused with a message that nothing was done. Select Refresh and try again.

## Your user account

This card shows your name, your role (Admin or Operator) and how you are signed in on this device:

- With a password, or a password and an authenticator code, or through an identity provider, it names the device, says whether the sign-in is remembered, and gives when it ends: at a latest time, or after a period without use. Through an identity provider, your role comes from your groups there every time you sign in.
- With an access token, there is no sign-out. An administrator can revoke the token.

Sign out ends a password or identity-provider sign-in and returns you to the sign-in page. It asks for no confirmation.

If the device belongs to no person's account, the card says there is nothing to manage. An administrator can attach it to an account on the workstation with `forgecommand account attach`.

## Change your password

1. Open Account and find Change your password.
2. Enter your current password.
3. Enter a new password of at least 12 characters, and type it again.
4. Select Change the password.

Changing your password signs you out everywhere else. This sign-in stays.

The controller checks your password and stores only a salted hash of it, so nobody can read it, administrators included.

## Authenticator app code

This card shows whether signing in with your password also needs a 6-digit code from an app. Its label reads On, Off or Setup not finished. The steps are under [Turn on an authenticator app](#turn-on-an-authenticator-app).

- An authenticator needs a password first. Without one, the card tells you to ask an administrator for a setup code.
- While you set it up, Cancel hides the key and the QR code. To finish later, start the setup again, which gives you a new key. If the QR code cannot be drawn, the card says so and you type the key.
- Starting the setup and turning the authenticator off need your password, and Turn it on needs the code from your app. Wrong attempts count like wrong sign-ins, and the waits grow.
- If you lose the app, an administrator can clear the authenticator.
- If your account signs in through an identity provider, the second factor is managed there.

## Turn on an authenticator app

1. Under Authenticator app code, enter your password and select Set up an authenticator.
2. Scan the code with an authenticator app (any app that makes time-based codes), or type the key into it. The key is shown only now.
3. Enter the 6-digit code from the app and select Turn it on.

To turn it off, enter your password and select Turn the authenticator off.

## Use the authenticator without internet

Codes are made from the key and the time, so making and checking one needs no network, on the phone or on the controller. Any app that makes time-based codes works offline once the key is in it. The key is shown as a QR code and as text you can type.

- Keep the clocks right. The controller accepts a code from its own 30-second step and from the step on either side, so codes start to fail when a clock is more than about 30 seconds off, and every code fails past about a minute. Keep the controller host on a time source inside the site. A wrong code on a confirmation sheet, or sent to the step-up endpoint of the API, is refused with words that name the authenticator and the clock.
- If your site does not allow phones, use an authenticator program on an approved computer, or a hardware token that lets you load your own key. You type the key into it as you would into an app. A token with a fixed key cannot be used, because it cannot take the key the controller shows.
- The authenticator is optional for each account. A site can run with passwords only. Starting the setup and turning the authenticator off still ask for your password, and the sheets on the Admin page ask for the password when the account has no authenticator.
- If a person loses the device, an administrator resets their password on the Admin page, in [Accounts](admin-page.md#accounts), and ticks the box to clear the authenticator. This also ends all their sign-ins, and the old password stops working. The person uses the new setup code to choose a password, then sets up the authenticator again. At the controller host the same is `forgecommand account reset-password Alex --clear-authenticator`, with the person's own name in place of Alex.

## Your sessions

Each entry on this card is an active browser sign-in. It shows the device, how it signed in, whether it is remembered, the address it came from, when it signed in, when it was last used and when it ends. The one you are using is marked This sign-in. Technical details holds the sign-in id. Access tokens are not listed.

End this sign-in and Sign out of this one act at once, with no confirmation. End all my other sessions appears when there is a sign-in other than this one. It opens a confirmation that says how many will end, or that the number could not be read. End the other sign-ins carries it out, and Cancel or Escape sends nothing.

An account holds up to 10 of these sign-ins. A new one beyond that ends the oldest. With none, the card reads "No browser sign-ins are active."

## End other sign-ins

Your sessions lists the active browser sign-ins of your account. Access tokens are not listed. End one of the sign-ins, or select End all my other sessions. A lost password or authenticator is reset by an administrator, who gives you a one-time setup code.

## Work preferences

This card sets what happens When you press Enter in Work:

- Queue the message (recommended) puts your message in line, and it runs after the current step. This is the default.
- Steer the running work sends it to the running work, which reads it at its next checkpoint.

The choice applies while work is running in a project and the Queue and Steer switch shows. Otherwise Enter sends your message.

Shift+Enter always adds a line, and you can still choose either way for a single message in Work while the switch shows. Your choice saves as soon as you select it, and the controller keeps it for your account instead of in this browser. If the card cannot read your choice, neither option is selected; select Refresh to try again. If a save fails, the card says so.
