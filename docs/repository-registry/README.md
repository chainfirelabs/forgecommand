# Repository Registry

`config/repositories.json` is versioned and identifies repositories by stable `repository_id`, not path. Every entry binds provider, namespace, authoritative remote, local checkout, default branch, visibility, network requirement, credential profile, policy, integration strategy, and explicitly configured publication targets. Only directories explicitly selected by the operator may be inspected.

`forgecommand repo add PATH` performs read-only Git discovery and prints a proposal; it writes nothing. The proposal reads the provider, remote address and default branch from the checkout's `origin` remote (the checkout must have that remote and a recorded default branch, or the command says what to run). It leaves `visibility` as `unknown`, and `credential_profile` and `policy_profile` as `REVIEW_REQUIRED`, with `review_required` true. Visibility, credential availability, protection rules, checks, and policy are the operator's to review; the command does not silently activate remote mutation.

`forgecommand repo add PATH --visibility V --plan` prints the entry, the registry before and after, and a digest, writes nothing, and exits 4. `--visibility` is required with `--plan` and `--confirm` (it is not guessed; `V` is `public`, `private` or `internal`). Optional flags: `--id ID` (default: `owner/name` read from the remote), `--policy-profile NAME` (default: the controller's `workspace_policy_profile`, which the policies file must define), `--credential-profile NAME` (default `none`: no credential is attached) and `--provider` (when the remote address does not show it). `--confirm DIGEST` writes `config/repositories.json` atomically (see the routes below). `forgecommand repo list` shows what is registered.

GitHub and GitLab authority is per repository. An internal repository may require a specific Virtual Private Network (VPN), such as WireGuard. Cross-provider publication and network authority are never inferred.

## Add a repository while the controller runs

Plan first. `forgecommand repo add PATH --visibility V --plan` reads the checkout and prints the plan and its digest. It writes nothing.

Then run the same command with `--confirm DIGEST`. The digest covers the registry file as it is now, every input, and the checkout it was made from: the checkout directory's device and inode, the `.git` directory's device and inode, a hash of `.git/config`, and the policies file. If any of these changes before you confirm, nothing is written. Make a new plan and read it again.

Which route `--confirm` takes depends on the controller:

- **Controller stopped.** `--confirm` writes `config/repositories.json`. The controller reads the registry when it starts, so start it after the change.
- **Controller running with a control socket.** The controller was started with `serve --control-socket PATH`. `--confirm` sends the change over that socket. On success it prints `ADDED` and "The running controller uses it from the next dispatch cycle." No stop or start is needed.
- **Controller running without a control socket.** `--confirm` refuses with `NO_CONTROL_SOCKET` and changes nothing. Stop the controller, run `--confirm`, then start it again. The service unit that workstation setup writes passes `--control-socket <controller root>/.runtime/state/control.sock` (for a controller root too long for that path, `%t/forgecommand-<16 hex characters>.sock` in the user's runtime directory instead; the controller records the path it bound, and `repo add` finds it there), so a default install does not land here; a unit written by an earlier setup does, until setup is run again and the service restarted once.

Live registration is for the workstation only. Only the same operating-system user can reach the control socket, and any network sender, including an API session or token, is refused. The change is also a human decision. While the legacy worker transport is configured (the one that runs a shell as your own user), the control socket refuses it. Set `omp_execution.transport` to `acp` and restart the controller, or use the stopped-controller route.

Through the running controller the path is checked more strictly: it must be a real folder with no symbolic link in any part of it, owned by the account the controller runs as, outside the controller's own folders, not a shared directory root, and not inside, above or equal to a registered checkout or a managed folder. A repository id or checkout that is already registered is refused (`DUPLICATE_ID`, `DUPLICATE_PATH`). If the reply from the controller is lost, the command says the outcome is unknown (`OUTCOME_UNKNOWN`); run `forgecommand repo list`, and if the repository is not there, repeat the same `--confirm` (it is safe to repeat).
