# Current work

This file is not shipped. It lists work in progress only: no finished work and no recently done entries. Each lane updates only its own block. When a slice is approved, the coordinator removes its block and writes its entry in CHANGELOG.md. Dated history of finished work is in CHANGELOG.md, under the version each slice shipped in. Planned work is in TODO.md and current limits are in LIMITATIONS.md.

ForgeCommand runs in SHADOW mode: paused and drained in its safe standby, with the read-only loopback API and dashboard. The controller cannot push, publish, merge into a real default branch, deploy, or change credentials. Force-push, destructive history changes, credential changes, controller self-deployment, approval bypass, model self-approval, and direct default-branch mutation remain forbidden.

## 1.0.0 release

- Owner: operator
- Slice: RC-REL-100 and its follow-ups
- Branch: main
- Goal: the first public release, version 1.0.0, tagged and redeployed.
- Steps done: version 1.0.0, qualification suite version 5, kind troubleshooting evidence at 1.0.0, the remote model server guide; batch 57 (Known limitations page, TODO.md, this file, the changelog by version and shipped) merged.
- Steps left: the batch 57 full gate and push; the operator's redeployment test and pre-release review; the operator tags the release.
- Next step: the batch 57 full gate.
- Blockers: none recorded.
- Last updated: 2026-12-13 5:01 PM
