#!/usr/bin/env python3
"""Derive the container's seed configuration from the repository's config directory.

Only workstation-specific paths change: the OMP executable and configuration
root are moved under the container state volume, and the repository registry
starts empty (the operator registers repositories that exist inside the
container).  Everything else, including SHADOW rollout, is copied unchanged.
No secret is read or written.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

STATE_ROOT = "/var/lib/forgecommand"
COPIED = ("policies.json", "retry-policy.json", "adapters.json", "capacity-policy.json", "retention-policy.json")


def make_seed(source: Path, target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    controller = json.loads((source / "controller.json").read_text(encoding="utf-8"))
    # The image's own convention, written over the source tree's placeholder values: where an agent program added to this image is expected to be.  The image
    # itself installs no agent program there; an operator who extends it supplies one (or sets other paths in the state volume's controller.json).
    controller["omp_executable"] = "/usr/local/bin/omp"
    controller["omp_configuration_root"] = f"{STATE_ROOT}/omp-config"
    controller["runtime_dir"] = ".runtime"
    # Containers upgrade only on request: `forgecommand upgrade plan` / `upgrade apply`.
    controller["schema_upgrade"] = "explicit"
    (target / "controller.json").write_text(json.dumps(controller, indent=2) + "\n", encoding="utf-8")
    registry = json.loads((source / "repositories.json").read_text(encoding="utf-8"))
    registry["repositories"] = {}
    (target / "repositories.json").write_text(json.dumps(registry, indent=2) + "\n", encoding="utf-8")
    for name in COPIED:
        if (source / name).is_file():
            shutil.copyfile(source / name, target / name)
    # FC-41.3d9: the Beta 2.0 execution policy that task routing reads.  Only `setup apply` writes it on a workstation, and setup never runs in the container.
    from forgecommand.workstation_setup import BETA_POLICY_RELATIVE, beta_execution_policy_text
    policy = target / BETA_POLICY_RELATIVE
    # FC-41.3d10: the seed is a non-secret, read-only template inside the image (routing profiles only, no credential), built and COPYed as root, so it must be
    # readable by the unprivileged runtime user: 0755 directory, 0644 file.  The entrypoint copies it onto the volume under umask 077, so the live copy there
    # is 0700/0600.
    policy.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    os.chmod(policy.parent, 0o755)
    descriptor = os.open(policy, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(beta_execution_policy_text())
    os.chmod(policy, 0o644)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: make_seed.py SOURCE_CONFIG_DIR TARGET_DIR")
    make_seed(Path(sys.argv[1]), Path(sys.argv[2]))
