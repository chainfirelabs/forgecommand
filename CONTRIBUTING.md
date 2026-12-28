# Contributing to ForgeCommand

Thank you for helping. Contributions are accepted under the Apache License 2.0 (see `LICENSE`): by submitting one you agree that it is licensed under those terms.

To report a vulnerability, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Set up and run the tests

Use Python 3.12 or later. Install from source with `python -m pip install .`, then run the deterministic suite as described in `docs/testing/README.md` (the runner is `scripts/run_tests_parallel.py`, which caps each module's memory with `systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0` and falls back to `prlimit --as` where there is no user manager, which can make real agent-tool tests fail falsely; `scripts/ci/gate.sh` installs the tools the suite needs and runs it the same way CI does). Tests must not reach the network, and a pull request runs the same gate in GitHub Actions with a read-only token.

## Sign off every commit

Every commit must carry a `Signed-off-by` line with your real name and an address you can be reached at, for example `Signed-off-by: Example Person <person@example.test>`. Git adds it for you:

```
git commit -s -m "Describe the change"
```

The sign-off certifies the Developer Certificate of Origin below. Forgot it? `git commit --amend -s` fixes the last commit; `git rebase --signoff` fixes a series.

## Developer Certificate of Origin

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```
