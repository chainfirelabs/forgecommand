# Third-party notices

ForgeCommand by ChainFire Labs is licensed under the Apache License 2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)). It bundles or installs the third-party components listed
here. Each keeps its own license; nothing here changes those licenses. Each component is compatible with distributing ForgeCommand under Apache-2.0: the MIT, ISC and SIL OFL 1.1 components are permissive and ship unmodified with their license text, the PSF-2.0 base image is permissive, and the GPL and LGPL programs are separate processes that ForgeCommand starts but does not link to, so they stay under their own licenses and do not relicense ForgeCommand. `tests/test_packaging.py` checks that every pinned package appears
in the first table and that no GPL, AGPL or LGPL Python dependency is shipped unless it has been reviewed and recorded in the test's allowlist.

## Python packages in the offline wheelhouse

These are the exact pins in `deploy/wheelhouse/runtime.lock` and `deploy/wheelhouse/build.lock`. The first three are installed into the
ForgeCommand environment and the container image. setuptools builds the ForgeCommand wheel. A source install puts it into the environment for that build and removes it again before the install finishes, so a finished install does not hold it. An install from a release bundle never installs it, and in the container image it exists only in the build stage, not in the final image.

| Package | Version | License | Used for | Installed at run time |
|---|---|---|---|---|
| jsonschema | 4.17.3 | MIT | Validating contracts and intents | yes |
| attrs | 26.1.0 | MIT | Required by jsonschema | yes |
| pyrsistent | 0.20.0 | MIT | Required by jsonschema | yes |
| setuptools | 84.2.1 | MIT | Building the ForgeCommand wheel | no (build only; removed before a source install finishes) |

## Bundled font

| Component | License | Where |
|---|---|---|
| Inter (variable font, `InterVariable.woff2`), Copyright (c) 2016 The Inter Project Authors, https://github.com/rsms/inter; the shipped file is identified by its sha256 693b77d4f32ee9b8bfc995589b5fad5e99adf2832738661f5402f9978429a8e3 (352240 bytes) | SIL Open Font License 1.1 | `src/forgecommand/templates/assets/fonts/`; the license text is `Inter-OFL.txt` beside the font and is also served at `/assets/fonts/Inter-OFL.txt` |

The font is served by the ForgeCommand service itself and is never loaded from the internet.

## Bundled icons

| Component | License | Where |
|---|---|---|
| The interface icons (navigation, status and menu marks, 24 x 24, stroke 2, round caps and joins) are drawn in the style of Lucide, https://lucide.dev, Copyright (c) for Lucide Contributors; the icon shapes follow Lucide's | ISC | inline `<svg>` in the page files and `sidebar.js` under `src/forgecommand/templates/`; nothing is fetched from the internet |

ISC License (Lucide): Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted,
provided that the above copyright notice and this permission notice appear in all copies.

## System tools in the container image

The container image is built from a pinned `python:3.12-slim` base and installs these Debian packages. They are separate programs that
ForgeCommand starts as ordinary processes. ForgeCommand does not link to, modify or redistribute their source.

| Component | License | Used for | Reviewed copyleft |
|---|---|---|---|
| Python 3.12 (base image) | PSF-2.0 | Runs ForgeCommand | no |
| git | GPL-2.0-only | Reads and writes the repositories ForgeCommand manages | yes (separate program, not linked) |
| bubblewrap | LGPL-2.0-or-later | Sandboxes each check | yes (separate program, not linked) |
| ca-certificates | GPL-2.0-or-later (scripts) and MPL-2.0 (certificate bundle) | Trust roots for outgoing HTTPS | yes (data and scripts, not linked) |
| openssh-client | OpenSSH license (BSD-style, ISC and public domain) | Connects to the machines that are reached over SSH | no |
| openssl | Apache-2.0 | Makes and checks the certificates the controller issues | no |

## Not bundled

The ChainFire Labs logo and icons under `src/forgecommand/templates/assets/brand/` and `docs/assets/` belong to ChainFire Labs. The
Apache License 2.0 ([LICENSE](LICENSE), section 6) grants no right to use the ChainFire Labs or ForgeCommand names or logo. No other fonts, scripts, styles or images are loaded from third parties.

## Derived security profiles

The seccomp profile in `deploy/security/seccomp/` is derived from the Docker (moby) default profile, `moby/profiles` `seccomp/default.json` at commit `6fe7deb`, which is Apache-2.0. The AppArmor profile in `deploy/security/apparmor/` is derived from moby's `docker-default` template (Apache-2.0). Both keep their changes listed in `deploy/security/README.md`.
