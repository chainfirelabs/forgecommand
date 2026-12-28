# Security policy

## Report a vulnerability privately

Email contact@chainfirelabs.com. Please do not open a public issue, a pull request or a discussion for a vulnerability, because that tells everyone about it before a fix exists.

## What to include

- The version you tested and how you installed it.
- What you did, step by step, and what you expected to happen.
- What happened instead, and what an attacker could gain from it.
- Logs, screenshots or a short script that reproduces it, if you have them. Remove real passwords, tokens and private repository contents first.
- Whether you plan to publish your findings, and when.

## What happens next

1. We read your report and reply to confirm we received it.
2. We try to reproduce the problem and tell you whether we accept it as a vulnerability.
3. We write a fix, test it, and release it. We keep you informed of progress and ask you to check the fix if you are willing.
4. When the fix is out, we describe the problem in the changelog and credit you if you want to be named.

Please give us time to release a fix before you share the details.

## Which versions get fixes

| Version | Fixes |
| --- | --- |
| 1.0.x | Yes |
| Earlier than 1.0.0 | No |

## Response targets

We aim to ship a fix within these times. The clock starts when an advisory about the problem is published.

| Severity | Target |
| --- | --- |
| Critical | 3 days |
| High | 14 days |
| Medium | 45 days |

The same targets apply to a bundled package, the base image or a pinned tool when an advisory about it is published. The dependency refresh steps are in [Releases and versions](docs/development/releases.md).
